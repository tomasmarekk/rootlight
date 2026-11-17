//! Exact-field occurrence observations share the isolated literal fixture lifecycle.
//! Every matrix cell comes from this tool's own public call; storage acceptance
//! remains gated by the literal harness's manifest, quarantine and activation proof.

use rootlight_ir::{SourceRef, SourceSpan};
use rootlight_mcp_contract::code_occurrences::{
    CodeOccurrencesEnvelope, CodeOccurrencesInput, OccurrenceRole,
};

use super::*;

const TOOL: &str = "code.occurrences";
const ANCHOR: &[u8] = b"literal_anchor";

/// Selects the unique physical identifier field while retaining immutable custody.
///
/// # Errors
/// Returns an invariant error for a missing or repeated anchor or invalid source.
pub(super) fn anchor_source(reference: &Value, bytes: &[u8]) -> Result<SourceRef, VerticalError> {
    let whole: SourceRef =
        serde_json::from_value(reference.clone()).map_err(|source| VerticalError::Json {
            action: "decode occurrence fixture source",
            source,
        })?;
    let mut matches = bytes
        .windows(ANCHOR.len())
        .enumerate()
        .filter(|(_, text)| *text == ANCHOR);
    let (start, _) = matches.next().ok_or(VerticalError::Invariant(
        "occurrence fixture omitted its physical anchor",
    ))?;
    if matches.next().is_some() || whole.content_hash() != rootlight_ids::content_hash(bytes) {
        return Err(VerticalError::Invariant(
            "occurrence fixture anchor or source hash is ambiguous",
        ));
    }
    let start = u64::try_from(start)
        .map_err(|_| VerticalError::Invariant("occurrence anchor offset overflowed"))?;
    let length = u64::try_from(ANCHOR.len())
        .map_err(|_| VerticalError::Invariant("occurrence anchor length overflowed"))?;
    let end = start.checked_add(length).ok_or(VerticalError::Invariant(
        "occurrence anchor extent overflowed",
    ))?;
    let span = SourceSpan::new(whole.span().file(), start, end)
        .map_err(|_| VerticalError::Invariant("occurrence anchor span is invalid"))?;
    Ok(SourceRef::new(
        whole.repository(),
        whole.generation(),
        span,
        whole.content_hash(),
        None,
    ))
}

fn adjacent_whitespace_source(reference: &Value, bytes: &[u8]) -> Result<SourceRef, VerticalError> {
    let anchor = anchor_source(reference, bytes)?;
    let end = anchor.span().start_byte();
    let start = end.checked_sub(1).ok_or(VerticalError::Invariant(
        "occurrence fixture has no byte before its identifier field",
    ))?;
    let offset = usize::try_from(start)
        .map_err(|_| VerticalError::Invariant("occurrence whitespace offset overflowed"))?;
    if !bytes.get(offset).is_some_and(u8::is_ascii_whitespace) {
        return Err(VerticalError::Invariant(
            "occurrence no-match fixture byte is not authored ASCII whitespace",
        ));
    }
    let span = SourceSpan::new(anchor.span().file(), start, end)
        .map_err(|_| VerticalError::Invariant("occurrence whitespace span is invalid"))?;
    Ok(SourceRef::new(
        anchor.repository(),
        anchor.generation(),
        span,
        anchor.content_hash(),
        None,
    ))
}

/// Encodes the fixed compact exact-source request without fallback selectors.
///
/// # Errors
/// Returns a JSON error if the typed source cannot be encoded.
pub(super) fn arguments(source: &SourceRef) -> Result<Value, VerticalError> {
    serde_json::to_value(source)
        .map(|source| json!({"source": source, "budget": {"max_tokens": 16_000}}))
        .map_err(|source| VerticalError::Json {
            action: "encode exact occurrence source",
            source,
        })
}

fn decode_success(
    outcome: ToolOutcome,
    input: &CodeOccurrencesInput,
) -> Result<CodeOccurrencesEnvelope, VerticalError> {
    require_tool_success(&outcome, TOOL)?;
    require_matrix_usage(&outcome.structured)?;
    let output: CodeOccurrencesEnvelope =
        serde_json::from_value(outcome.structured).map_err(|source| VerticalError::Json {
            action: "decode exact occurrence evidence",
            source,
        })?;
    if !output.is_valid_for(input) {
        return Err(VerticalError::Invariant(
            "occurrence result lost exact source custody or atomic completion",
        ));
    }
    Ok(output)
}

fn query(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    label: &str,
    arguments: Value,
) -> Result<CodeOccurrencesEnvelope, VerticalError> {
    let input =
        serde_json::from_value(arguments.clone()).map_err(|source| VerticalError::Json {
            action: "decode exact occurrence request",
            source,
        })?;
    let outcome =
        call_tool_with_admission_retry(label, process, catalog, transcript, TOOL, arguments)?;
    decode_success(outcome, &input)
}

/// Executes and validates a nonempty exact-field read in the current process frame.
///
/// # Errors
/// Returns public transport, schema, budget, custody or retained-definition failures.
pub(super) fn snapshot(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    label: &str,
    source: &SourceRef,
) -> Result<CodeOccurrencesEnvelope, VerticalError> {
    let output = query(process, catalog, transcript, label, arguments(source)?)?;
    if !output
        .data
        .occurrences
        .iter()
        .any(|row| row.role == OccurrenceRole::Definition)
    {
        return Err(VerticalError::Invariant(
            "occurrence fixture did not return a retained definition at its exact field",
        ));
    }
    Ok(output)
}

fn same_evidence(left: &CodeOccurrencesEnvelope, right: &CodeOccurrencesEnvelope) -> bool {
    left.repository == right.repository
        && left.generation == right.generation
        && left.data.source == right.data.source
        && left.data.occurrences == right.data.occurrences
        && left.data.provenance == right.data.provenance
}

fn cell(state: &'static str) -> ToolMatrixCell {
    ToolMatrixCell::executed(
        TOOL,
        state,
        "success",
        "complete retained occurrences preserve exact physical field, targets and actual producer custody",
        "matched_exact_repository_generation_file_hash_span",
        "validated_complete_without_continuation",
        "measured_nonplaceholder",
        None,
    )
}

/// Records this tool's own immutable evidence after retained, restart or storage recovery.
///
/// # Errors
/// Returns transport or evidence failure, including changed targets or producer custody.
pub(super) fn record_retained(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    state: &'static str,
    baseline: &CodeOccurrencesEnvelope,
    cells: &mut Vec<ToolMatrixCell>,
) -> Result<(), VerticalError> {
    let restored = snapshot(
        process,
        catalog,
        transcript,
        &format!("occurrences.{state}"),
        &baseline.data.source,
    )?;
    if !same_evidence(&restored, baseline) {
        return Err(VerticalError::Invariant(
            "retained occurrence evidence changed its records or producer identities",
        ));
    }
    cells.push(cell(state));
    Ok(())
}

/// Checks the exact-source request made while persisted-head recovery is in flight.
///
/// # Errors
/// Accepts only a stale-generation refusal or the unchanged complete retained proof.
pub(super) fn validate_recovery_trigger(
    outcome: &ToolOutcome,
    baseline: &CodeOccurrencesEnvelope,
) -> Result<(), VerticalError> {
    if outcome.is_error {
        require_domain_error(outcome, "STALE_GENERATION")?;
        if outcome.structured.get("data").is_some() {
            return Err(VerticalError::Invariant(
                "occurrence recovery refusal exposed a partial result",
            ));
        }
        return Ok(());
    }
    let input: CodeOccurrencesInput = serde_json::from_value(arguments(&baseline.data.source)?)
        .map_err(|source| VerticalError::Json {
            action: "decode recovery occurrence request",
            source,
        })?;
    let output = decode_success(
        ToolOutcome {
            structured: outcome.structured.clone(),
            is_error: false,
        },
        &input,
    )?;
    if !same_evidence(&output, baseline) {
        return Err(VerticalError::Invariant(
            "recovery occurrence result changed its exact retained proof",
        ));
    }
    Ok(())
}

/// Exercises source refusal, role unions, atomic budgets, version refusal and cancellation.
/// Subsequent retained/restart/storage callbacks reuse only its immutable baseline.
///
/// # Errors
/// Returns actual process, schema or occurrence-contract failures before recording an unverified state.
pub(super) fn exercise(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    reference: &Value,
    bytes: &[u8],
    cancellation_reference: &Value,
    cells: &mut Vec<ToolMatrixCell>,
) -> Result<CodeOccurrencesEnvelope, VerticalError> {
    let source = anchor_source(reference, bytes)?;
    let baseline = snapshot(process, catalog, transcript, "occurrences.fresh", &source)?;
    let whitespace = adjacent_whitespace_source(reference, bytes)?;
    let empty = query(
        process,
        catalog,
        transcript,
        "occurrences.unfiltered-no-match",
        arguments(&whitespace)?,
    )?;
    if empty.data.source != whitespace
        || !empty.data.occurrences.is_empty()
        || !empty.data.provenance.is_empty()
        || empty.data.read_usage.results != 0
    {
        return Err(VerticalError::Invariant(
            "unfiltered whitespace occurrence query widened its exact source or invented evidence",
        ));
    }
    for roles in [json!([]), json!(["definition", "reference"])] {
        let mut input = arguments(&source)?;
        input["roles"] = roles.clone();
        let filtered = query(
            process,
            catalog,
            transcript,
            "occurrences.role-union",
            input,
        )?;
        let selected: Vec<_> = baseline
            .data
            .occurrences
            .iter()
            .filter(|row| {
                roles
                    .as_array()
                    .is_some_and(|roles| roles.contains(&json!(row.role)))
            })
            .cloned()
            .collect();
        let selected_producers: BTreeSet<_> = selected.iter().map(|row| row.provenance).collect();
        let provenance: Vec<_> = baseline
            .data
            .provenance
            .iter()
            .filter(|producer| selected_producers.contains(&producer.id))
            .cloned()
            .collect();
        if filtered.data.occurrences != selected || filtered.data.provenance != provenance {
            return Err(VerticalError::Invariant(
                "occurrence role union omitted or changed retained evidence or producer custody",
            ));
        }
    }
    cells.push(cell("fresh_success"));
    for (state, field, value, code) in [
        (
            "missing_repository",
            "repository",
            json!(RepositoryId::from_bytes([0xec; 16])),
            "CONFLICT",
        ),
        (
            "missing_generation",
            "generation",
            json!(GenerationId::from_bytes([0xed; 20])),
            "STALE_GENERATION",
        ),
    ] {
        let mut input = arguments(&source)?;
        input["source"][field] = value;
        let outcome = call_tool(
            &format!("occurrences.{state}"),
            process,
            catalog,
            transcript,
            TOOL,
            input,
        )?;
        // Generation custody is checked before repository discovery on exact-source reads.
        record_matrix_error(
            cells,
            TOOL,
            state,
            outcome,
            code,
            "exact source custody is unavailable; no active-generation fallback is permitted",
        )?;
    }
    let mut input = arguments(&source)?;
    input["budget"]["max_tokens"] = json!(100);
    let outcome = call_tool(
        "occurrences.atomic-budget",
        process,
        catalog,
        transcript,
        TOOL,
        input,
    )?;
    if outcome.structured.get("data").is_some() {
        return Err(VerticalError::Invariant(
            "occurrence budget refusal returned a cropped proof",
        ));
    }
    record_matrix_error(
        cells,
        TOOL,
        "truncated",
        outcome,
        "BUDGET_EXCEEDED",
        "the complete proof exceeds the caller budget and is refused without rows or paging",
    )?;
    let input = arguments(&source)?;
    catalog.validate_input(TOOL, &input)?;
    let response = process.request(transcript, "occurrences.unsupported-version".to_owned(), "tools/call", json!({"name": TOOL, "arguments": input, "_meta": {"rootlight/toolContractVersion": "99.0"}}))?;
    let outcome = catalog.validate_result(TOOL, &response.response)?;
    record_matrix_error(
        cells,
        TOOL,
        "unsupported_capability",
        outcome,
        "PROTOCOL_MISMATCH",
        "unsupported occurrence-tool major is refused before source access",
    )?;
    let cancel_source: SourceRef =
        serde_json::from_value(cancellation_reference.clone()).map_err(|source| {
            VerticalError::Json {
                action: "decode occurrence cancellation source",
                source,
            }
        })?;
    let input = arguments(&cancel_source)?;
    catalog.validate_input(TOOL, &input)?;
    let id = process.begin_tool_request(
        transcript,
        "occurrences.cancellable-request",
        TOOL,
        catalog.contract_version(TOOL)?,
        input,
    )?;
    process.notification(
        transcript,
        "occurrences.cancel".to_owned(),
        "notifications/cancelled",
        json!({"requestId": id, "reason": "cancel exact occurrence read"}),
    )?;
    let ping = process.request(
        transcript,
        "occurrences.cancel-follow-up".to_owned(),
        "ping",
        json!({}),
    )?;
    if ping.response["result"] != json!({}) {
        return Err(VerticalError::Invariant(
            "occurrence cancellation did not preserve transport responsiveness",
        ));
    }
    let mut cancelled = ToolMatrixCell::cancelled(
        TOOL,
        "cancelled exact-source request produces no partial response and leaves transport reusable",
    );
    cancelled.identity = "cancelled_exact_source_request";
    cancelled.completeness = "no_partial_occurrence_response";
    cells.push(cancelled);
    Ok(baseline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::FileId;

    fn reference(bytes: &[u8]) -> Value {
        serde_json::to_value(SourceRef::new(
            RepositoryId::from_bytes([1; 16]),
            GenerationId::from_bytes([2; 20]),
            SourceSpan::new(
                FileId::from_bytes([3; 20]),
                0,
                u64::try_from(bytes.len()).unwrap(),
            )
            .unwrap(),
            rootlight_ids::content_hash(bytes),
            None,
        ))
        .unwrap()
    }

    #[test]
    fn callback_selects_the_physical_field_and_preserves_all_custody_components() {
        let bytes = b"pub fn literal_anchor() {}\n";
        let whole: SourceRef = serde_json::from_value(reference(bytes)).unwrap();
        let source = anchor_source(&reference(bytes), bytes).unwrap();
        assert_eq!(source.span().start_byte(), 7);
        assert_eq!(source.span().end_byte(), 21);
        assert_eq!(source.repository(), whole.repository());
        assert_eq!(source.generation(), whole.generation());
        assert_eq!(source.span().file(), whole.span().file());
        assert_eq!(source.content_hash(), whole.content_hash());
        assert!(anchor_source(&reference(bytes), b"literal_anchor literal_anchor").is_err());
        assert!(anchor_source(&reference(bytes), b"different source").is_err());
    }

    #[test]
    fn exact_source_callback_has_no_active_profile_batch_or_paging_selector() {
        let bytes = b"pub fn literal_anchor() {}\n";
        let source = anchor_source(&reference(bytes), bytes).unwrap();
        let input = arguments(&source).unwrap();
        assert_eq!(input.as_object().unwrap().len(), 2);
        assert_eq!(input["budget"]["max_tokens"], 16_000);
        let typed: CodeOccurrencesInput = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(typed.source, source);
        assert!(typed.roles.is_none());
        for field in [
            "repository",
            "generation",
            "response_profile",
            "cursor",
            "max_results",
            "operations",
        ] {
            let mut malformed = input.clone();
            malformed[field] = json!("active");
            assert!(
                serde_json::from_value::<CodeOccurrencesInput>(malformed).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn unfiltered_no_match_uses_verified_adjacent_whitespace_with_the_same_custody() {
        let bytes = b"pub fn literal_anchor() {}\n";
        let anchor = anchor_source(&reference(bytes), bytes).unwrap();
        let whitespace = adjacent_whitespace_source(&reference(bytes), bytes).unwrap();
        assert_eq!(whitespace.span().start_byte(), 6);
        assert_eq!(whitespace.span().end_byte(), 7);
        assert_eq!(whitespace.repository(), anchor.repository());
        assert_eq!(whitespace.generation(), anchor.generation());
        assert_eq!(whitespace.span().file(), anchor.span().file());
        assert_eq!(whitespace.content_hash(), anchor.content_hash());
        let arguments = arguments(&whitespace).unwrap();
        assert!(arguments.get("roles").is_none());
        let input: CodeOccurrencesInput = serde_json::from_value(arguments).unwrap();
        assert!(input.roles.is_none());
        assert_eq!(input.source, whitespace);
        let adjacent_non_whitespace = b"pub fn/literal_anchor() {}\n";
        assert!(
            adjacent_whitespace_source(
                &reference(adjacent_non_whitespace),
                adjacent_non_whitespace,
            )
            .is_err()
        );
    }
}
