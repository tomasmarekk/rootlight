//! First-slice admission and correlation for retained EditorConfig inquiries.
//! A valid outcome can carry explicit uncertainty without weakening source custody.

use rootlight_protocol::{MAX_FIRST_SLICE_BUDGET_RESULTS, SOURCE_EDITORCONFIG_PROTOCOL_MINOR};

use super::{
    FirstSliceEffectiveBudget, FirstSliceIpcRequest, FirstSliceIpcResponse, PublicError,
    code_occurrences::same_geometry, daemon, first_slice_schema_matches, invalid_argument,
    require_first_slice_schema, validate_source_reference,
};
use daemon::{
    FirstSliceSourceRef, SourceEditorConfigDerivation, SourceEditorConfigRequest,
    SourceEditorConfigResponse, SourceEditorConfigSettings, SourceEditorConfigUnknown,
    SourceEditorConfigValue, SourceEditorConfigWitness, source_editor_config_derivation,
    source_editor_config_evaluation_unknown, source_editor_config_response,
    source_editor_config_unknown, source_editor_config_value,
};

pub(super) fn validate_request(
    request: &SourceEditorConfigRequest,
) -> Result<(), Box<PublicError>> {
    require_first_slice_schema(request.schema_version.as_ref())?;
    let source = request
        .source
        .as_ref()
        .ok_or_else(|| Box::new(invalid_argument("editorconfig source is required")))?;
    validate_source_reference(source)?;
    if source.start_byte != 0 {
        return Err(Box::new(invalid_argument(
            "editorconfig requires a whole-file source",
        )));
    }
    Ok(())
}

pub(super) fn correlates(
    request: &SourceEditorConfigRequest,
    response: &SourceEditorConfigResponse,
    minor: u32,
) -> bool {
    use source_editor_config_response::Outcome;

    if minor < SOURCE_EDITORCONFIG_PROTOCOL_MINOR
        || validate_request(request).is_err()
        || !first_slice_schema_matches(response.schema_version.as_ref())
        || response.path.is_empty()
    {
        return false;
    }
    let (Some(expected), Some(source), Some(outcome)) =
        (&request.source, &response.source, &response.outcome)
    else {
        return false;
    };
    if !same_geometry(source, expected) {
        return false;
    }
    match outcome {
        Outcome::Effective(settings) => settings_correlate(settings, expected),
        Outcome::Unknown(unknown) => unknown_correlates(unknown, expected),
    }
}

pub(super) fn budget_correlates(
    request: &FirstSliceIpcRequest,
    response: &FirstSliceIpcResponse,
    budget: Option<FirstSliceEffectiveBudget>,
) -> bool {
    let (
        FirstSliceIpcRequest::SourceEditorConfig(_),
        FirstSliceIpcResponse::SourceEditorConfig(response),
        Some(budget),
    ) = (request, response, budget)
    else {
        return true;
    };
    match response.outcome.as_ref() {
        Some(source_editor_config_response::Outcome::Effective(settings)) => {
            u64::try_from(settings.properties.len()).is_ok_and(|count| count <= budget.results())
        }
        _ => true,
    }
}

fn settings_correlate(
    settings: &SourceEditorConfigSettings,
    expected: &FirstSliceSourceRef,
) -> bool {
    u64::try_from(settings.properties.len())
        .is_ok_and(|count| count <= MAX_FIRST_SLICE_BUDGET_RESULTS)
        && settings
            .properties
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name)
        && settings
            .root
            .as_ref()
            .is_none_or(|witness| witness_correlates(witness, expected, false))
        && settings.properties.iter().all(|property| {
            !property.name.is_empty()
                && property.value.as_ref().is_some_and(valid_value)
                && property
                    .evidence
                    .as_ref()
                    .is_some_and(|witness| witness_correlates(witness, expected, true))
                && property
                    .derivation
                    .as_ref()
                    .is_none_or(|rule| derivation_correlates(rule, expected))
        })
}

fn valid_value(value: &SourceEditorConfigValue) -> bool {
    use source_editor_config_value::Kind;
    match value.kind.as_ref() {
        Some(Kind::Choice(choice)) => (1..=10).contains(choice),
        Some(Kind::Columns(columns)) => *columns > 0,
        Some(
            Kind::Boolean(_)
            | Kind::Text(_)
            | Kind::Unset(_)
            | Kind::Invalid(_)
            | Kind::Unsupported(_),
        ) => true,
        None => false,
    }
}

fn derivation_correlates(
    rule: &SourceEditorConfigDerivation,
    expected: &FirstSliceSourceRef,
) -> bool {
    use source_editor_config_derivation::Kind;
    match rule.kind.as_ref() {
        Some(Kind::TabWidthFromIndentSize(_) | Kind::IndentSizeFromIndentStyle(_)) => true,
        Some(Kind::IndentSizeFromTabWidth(rule)) => rule
            .tab_request
            .as_ref()
            .is_some_and(|witness| witness_correlates(witness, expected, true)),
        None => false,
    }
}

fn unknown_correlates(unknown: &SourceEditorConfigUnknown, expected: &FirstSliceSourceRef) -> bool {
    use source_editor_config_evaluation_unknown::Kind;
    use source_editor_config_unknown::Reason;

    match unknown.reason.as_ref() {
        Some(Reason::UnobservedAncestry(_)) => true,
        Some(Reason::Evaluation(reason)) => match reason.kind.as_ref() {
            Some(Kind::InvalidTarget(_) | Kind::InvalidAncestry(_) | Kind::AboveRepository(_)) => {
                true
            }
            Some(Kind::Unavailable(value)) => (1..=7).contains(&value.reason),
            Some(Kind::Unsupported(value)) => {
                (1..=4).contains(&value.reason)
                    && value
                        .source
                        .as_ref()
                        .is_some_and(|source| source_is_bound_to(source, expected))
            }
            None => false,
        },
        None => false,
    }
}

fn witness_correlates(
    witness: &SourceEditorConfigWitness,
    expected: &FirstSliceSourceRef,
    section_required: bool,
) -> bool {
    let (Some(key), Some(value)) = (&witness.key, &witness.value) else {
        return false;
    };
    let matches_key = |source: &FirstSliceSourceRef| {
        source_is_bound_to(source, expected)
            && source.file == key.file
            && source.content_hash == key.content_hash
    };
    source_is_bound_to(key, expected)
        && key.start_byte < key.end_byte
        && matches_key(value)
        && key.end_byte <= value.start_byte
        && match (&witness.section, section_required) {
            (Some(section), true) => {
                matches_key(section)
                    && section.start_byte < section.end_byte
                    && section.end_byte <= key.start_byte
            }
            (None, false) => value.start_byte < value.end_byte,
            _ => false,
        }
}

fn source_is_bound_to(source: &FirstSliceSourceRef, expected: &FirstSliceSourceRef) -> bool {
    validate_source_reference(source).is_ok()
        && source.repository == expected.repository
        && source.generation == expected.generation
        && (source.file != expected.file
            || (source.content_hash == expected.content_hash
                && source.end_byte <= expected.end_byte))
}

#[cfg(test)]
mod tests;
