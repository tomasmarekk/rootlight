//! Project an immutable typed EditorConfig result into its public MCP contract.

use std::collections::BTreeMap;

use super::*;
use rootlight_mcp_contract::source_editorconfig as contract;

pub(super) async fn execute<P: FirstSliceClientPort>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError> {
    let input: contract::SourceEditorConfigInput =
        decode_input(arguments).map_err(|_| ToolExecutionError::new(invalid_arguments.clone()))?;
    if !input.is_valid() {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let source = &input.source;
    let lines = source
        .line_hint()
        .map(|hint| hint.start_line()..=hint.end_line());
    let selected = client::SourceReference::new(
        source.repository(),
        source.generation(),
        source.span().file(),
        source.span().start_byte()..source.span().end_byte(),
        source.content_hash(),
        lines,
    )
    .map_err(|_| ToolExecutionError::new(invalid_arguments.clone()))?;
    let started_at = prepare_port(&port, &cancellation).await?;
    let options = budget.projected_response_options()?;
    let result = await_port(
        port.source_editorconfig(selected, options, cancellation.clone()),
        cancellation.clone(),
    )
    .await?;
    let source = client_source_ref(&result.source)?;
    let maximums = budget.limits.maximums();
    let output = contract::SourceEditorConfigEnvelope {
        schema_version: contract::SourceEditorConfigVersion::V1_0,
        repository: source.repository(),
        generation: source.generation(),
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: ResultCompleteness::complete(),
        usage: UsageSummary {
            // The daemon enforces the storage budget. It does not send its examined-row count.
            rows: 0,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "source-editorconfig".to_owned(),
        },
        data: contract::SourceEditorConfigData {
            source,
            path: result.path,
            outcome: project_outcome(result.outcome, maximums.results, &cancellation)?,
        },
        trust: TrustClassification::UntrustedRepositoryData,
    };
    if !output.is_valid_for(&input) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let serialized = serialize_measured_success(output, started_at, budget.limits, |output| {
        &mut output.usage
    })?;
    let elapsed = started_at.elapsed();
    if elapsed > Duration::from_millis(maximums.time_ms) {
        return Err(final_response_budget_error(
            "wall_time_ms",
            maximums.time_ms,
            u64::try_from(elapsed.as_micros().div_ceil(1_000)).unwrap_or(u64::MAX),
        ));
    }
    if cancellation.is_cancelled() {
        return Err(internal(ToolExecutionFailure::Executor));
    }
    Ok(serialized)
}

fn project_outcome(
    outcome: client::SourceEditorConfigOutcome,
    max_results: u64,
    cancellation: &RequestCancellation,
) -> Result<contract::SourceEditorConfigOutcome, ToolExecutionError> {
    match outcome {
        client::SourceEditorConfigOutcome::Effective { settings } => {
            let count = settings.properties.len() as u64;
            if count > max_results {
                return Err(final_response_budget_error("results", max_results, count));
            }
            let mut properties = BTreeMap::new();
            for (name, property) in settings.properties {
                if cancellation.is_cancelled() {
                    return Err(internal(ToolExecutionFailure::Executor));
                }
                properties.insert(
                    name,
                    contract::EditorConfigProperty {
                        value: project_value(property.value),
                        evidence: project_witness(property.evidence)?,
                        derivation: RequiredNullable(
                            property.derivation.map(project_derivation).transpose()?,
                        ),
                    },
                );
            }
            Ok(contract::SourceEditorConfigOutcome::Effective {
                settings: Box::new(contract::EditorConfigSettings {
                    properties,
                    root: RequiredNullable(settings.root.map(project_witness).transpose()?),
                }),
            })
        }
        client::SourceEditorConfigOutcome::Unknown { reason } => {
            Ok(contract::SourceEditorConfigOutcome::Unknown {
                reason: match reason {
                    client::SourceEditorConfigUnknown::UnobservedAncestry => {
                        contract::SourceEditorConfigUnknown::UnobservedAncestry
                    }
                    client::SourceEditorConfigUnknown::Evaluation(reason) => {
                        contract::SourceEditorConfigUnknown::Evaluation(project_unknown(reason)?)
                    }
                },
            })
        }
    }
}

fn project_witness(
    witness: client::EditorConfigWitness,
) -> Result<contract::EditorConfigWitness, ToolExecutionError> {
    Ok(contract::EditorConfigWitness {
        directory: witness.directory,
        section: RequiredNullable(
            witness
                .section
                .as_ref()
                .map(client_source_ref)
                .transpose()?,
        ),
        key: client_source_ref(&witness.key)?,
        value: client_source_ref(&witness.value)?,
    })
}

fn project_value(value: client::EditorConfigValue) -> contract::EditorConfigValue {
    use client::{EditorConfigChoice as ClientChoice, EditorConfigValue as ClientValue};
    use contract::{EditorConfigChoice as Choice, EditorConfigValue as Value};

    match value {
        ClientValue::Choice(choice) => Value::Choice(match choice {
            ClientChoice::Space => Choice::Space,
            ClientChoice::Tab => Choice::Tab,
            ClientChoice::Lf => Choice::Lf,
            ClientChoice::Cr => Choice::Cr,
            ClientChoice::CrLf => Choice::CrLf,
            ClientChoice::Latin1 => Choice::Latin1,
            ClientChoice::Utf8 => Choice::Utf8,
            ClientChoice::Utf8Bom => Choice::Utf8Bom,
            ClientChoice::Utf16Be => Choice::Utf16Be,
            ClientChoice::Utf16Le => Choice::Utf16Le,
        }),
        ClientValue::Boolean(value) => Value::Boolean(value),
        ClientValue::Columns(value) => Value::Columns(value),
        ClientValue::Text(value) => Value::Text(value),
        ClientValue::Unset => Value::Unset,
        ClientValue::Invalid(value) => Value::Invalid(value),
        ClientValue::Unsupported(value) => Value::Unsupported(value),
    }
}

fn project_derivation(
    derivation: client::EditorConfigDerivation,
) -> Result<contract::EditorConfigDerivation, ToolExecutionError> {
    use client::EditorConfigDerivation as ClientRule;
    use contract::EditorConfigDerivation as Rule;

    Ok(match derivation {
        ClientRule::TabWidthFromIndentSize => Rule::TabWidthFromIndentSize,
        ClientRule::IndentSizeFromIndentStyle => Rule::IndentSizeFromIndentStyle,
        ClientRule::IndentSizeFromTabWidth { tab_request } => Rule::IndentSizeFromTabWidth {
            tab_request: Box::new(project_witness(*tab_request)?),
        },
    })
}

fn project_unknown(
    reason: client::EditorConfigUnknown,
) -> Result<contract::EditorConfigUnknown, ToolExecutionError> {
    use client::{
        EditorConfigParseFailure as ClientFailure, EditorConfigUnavailable as ClientUnavailable,
        EditorConfigUnknown as ClientReason,
    };
    use contract::{
        EditorConfigParseFailure as Failure, EditorConfigUnavailable as Unavailable,
        EditorConfigUnknown as Reason,
    };

    Ok(match reason {
        ClientReason::InvalidTarget => Reason::InvalidTarget,
        ClientReason::InvalidAncestry => Reason::InvalidAncestry,
        ClientReason::AboveRepository => Reason::AboveRepository,
        ClientReason::Unavailable { directory, reason } => Reason::Unavailable {
            directory,
            reason: match reason {
                ClientUnavailable::Unobserved => Unavailable::Unobserved,
                ClientUnavailable::Excluded => Unavailable::Excluded,
                ClientUnavailable::Link => Unavailable::Link,
                ClientUnavailable::NonRegular => Unavailable::NonRegular,
                ClientUnavailable::Oversized => Unavailable::Oversized,
                ClientUnavailable::Unreadable => Unavailable::Unreadable,
                ClientUnavailable::NotAdmitted => Unavailable::NotAdmitted,
            },
        },
        ClientReason::Unsupported {
            directory,
            reason,
            source,
        } => Reason::Unsupported {
            directory,
            reason: match reason {
                ClientFailure::Encoding => Failure::Encoding,
                ClientFailure::Line => Failure::Line,
                ClientFailure::Glob => Failure::Glob,
                ClientFailure::Limit => Failure::Limit,
            },
            source: client_source_ref(&source)?,
        },
    })
}
