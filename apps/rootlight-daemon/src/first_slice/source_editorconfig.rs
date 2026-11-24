//! Project retained effective EditorConfig results into the daemon protocol.
//! This route uses the ordinary private generation barrier before opening authority.

use super::*;
use rootlight_protocol::SOURCE_EDITORCONFIG_PROTOCOL_MINOR;
use rootlight_query::editorconfig::{
    EditorConfigChoice, EditorConfigDerivation, EditorConfigParseFailure, EditorConfigSettings,
    EditorConfigUnavailable, EditorConfigUnknown, EditorConfigValue, EditorConfigWitness,
};
use rootlight_service::{
    SourceEditorConfigOutcome, SourceEditorConfigResult, SourceEditorConfigUnknown,
};

#[cfg(test)]
mod tests;

pub(super) fn require_protocol(minor: u32) -> Result<(), PublicError> {
    if minor < SOURCE_EDITORCONFIG_PROTOCOL_MINOR {
        Err(unsupported_capability())
    } else {
        Ok(())
    }
}

pub(super) fn request_source(
    request: &daemon::SourceEditorConfigRequest,
) -> Result<SourceRef, PublicError> {
    let source = source_ref_from_wire(request.source.as_ref().ok_or_else(invalid_argument)?)?;
    if source.span().start_byte() != 0 {
        return Err(invalid_argument());
    }
    Ok(source)
}

pub(super) fn execute(
    service: &FirstSliceService,
    request: daemon::SourceEditorConfigRequest,
    context: &FirstSliceIpcContext,
) -> Result<daemon::SourceEditorConfigResponse, PublicError> {
    require_protocol(context.selected_protocol_minor)?;
    let started = Instant::now();
    let source = request_source(&request)?;
    let budget = service_budget(context);
    let result = service
        .source_editorconfig(&source, budget, &context.cancellation)
        .map_err(service_error)?;
    let response = project(result, &context.cancellation)?;
    context
        .cancellation
        .check()
        .map_err(|error| cancellation_error(error.reason()))?;
    if started.elapsed() >= budget.query().max_duration() {
        return Err(budget_exceeded());
    }
    Ok(response)
}

fn project(
    result: SourceEditorConfigResult,
    cancellation: &Cancellation,
) -> Result<daemon::SourceEditorConfigResponse, PublicError> {
    use daemon::source_editor_config_response::Outcome;

    let SourceEditorConfigResult {
        source,
        path,
        outcome,
        ..
    } = result;
    let outcome = match outcome {
        SourceEditorConfigOutcome::Effective { settings } => {
            Outcome::Effective(Box::new(project_settings(*settings, cancellation)?))
        }
        SourceEditorConfigOutcome::Unknown { reason } => Outcome::Unknown(project_unknown(reason)),
    };
    Ok(daemon::SourceEditorConfigResponse {
        schema_version: Some(schema_version()),
        source: Some(source_ref_to_wire(&source)),
        path,
        outcome: Some(outcome),
    })
}

fn project_settings(
    settings: EditorConfigSettings,
    cancellation: &Cancellation,
) -> Result<daemon::SourceEditorConfigSettings, PublicError> {
    let mut properties = Vec::new();
    properties
        .try_reserve_exact(settings.properties.len())
        .map_err(|_| resource_exhausted())?;
    for (name, setting) in settings.properties {
        cancellation
            .check()
            .map_err(|error| cancellation_error(error.reason()))?;
        properties.push(daemon::SourceEditorConfigProperty {
            name,
            value: Some(project_value(setting.value)),
            evidence: Some(project_witness(setting.evidence)),
            derivation: setting.derivation.map(project_derivation),
        });
    }
    Ok(daemon::SourceEditorConfigSettings {
        properties,
        root: settings.root.map(project_witness),
    })
}

fn project_value(value: EditorConfigValue) -> daemon::SourceEditorConfigValue {
    use daemon::source_editor_config_value::Kind;

    let kind = match value {
        EditorConfigValue::Choice(choice) => Kind::Choice(project_choice(choice) as i32),
        EditorConfigValue::Boolean(value) => Kind::Boolean(value),
        EditorConfigValue::Columns(value) => Kind::Columns(value.get()),
        EditorConfigValue::Text(text) => Kind::Text(text),
        EditorConfigValue::Unset => Kind::Unset(daemon::SourceEditorConfigMarker {}),
        EditorConfigValue::Invalid(text) => Kind::Invalid(text),
        EditorConfigValue::Unsupported(text) => Kind::Unsupported(text),
    };
    daemon::SourceEditorConfigValue { kind: Some(kind) }
}

fn project_choice(choice: EditorConfigChoice) -> daemon::SourceEditorConfigChoice {
    use daemon::SourceEditorConfigChoice as Wire;

    match choice {
        EditorConfigChoice::Space => Wire::Space,
        EditorConfigChoice::Tab => Wire::Tab,
        EditorConfigChoice::Lf => Wire::Lf,
        EditorConfigChoice::Cr => Wire::Cr,
        EditorConfigChoice::CrLf => Wire::Crlf,
        EditorConfigChoice::Latin1 => Wire::Latin1,
        EditorConfigChoice::Utf8 => Wire::Utf8,
        EditorConfigChoice::Utf8Bom => Wire::Utf8Bom,
        EditorConfigChoice::Utf16Be => Wire::Utf16Be,
        EditorConfigChoice::Utf16Le => Wire::Utf16Le,
    }
}

fn project_witness(witness: EditorConfigWitness) -> daemon::SourceEditorConfigWitness {
    daemon::SourceEditorConfigWitness {
        directory: witness.directory,
        section: witness.section.as_ref().map(source_ref_to_wire),
        key: Some(source_ref_to_wire(&witness.key)),
        value: Some(source_ref_to_wire(&witness.value)),
    }
}

fn project_derivation(rule: EditorConfigDerivation) -> daemon::SourceEditorConfigDerivation {
    use daemon::source_editor_config_derivation::Kind;

    let kind = match rule {
        EditorConfigDerivation::TabWidthFromIndentSize => {
            Kind::TabWidthFromIndentSize(daemon::SourceEditorConfigMarker {})
        }
        EditorConfigDerivation::IndentSizeFromIndentStyle => {
            Kind::IndentSizeFromIndentStyle(daemon::SourceEditorConfigMarker {})
        }
        EditorConfigDerivation::IndentSizeFromTabWidth { tab_request } => {
            Kind::IndentSizeFromTabWidth(Box::new(
                daemon::SourceEditorConfigIndentSizeFromTabWidth {
                    tab_request: Some(project_witness(*tab_request)),
                },
            ))
        }
    };
    daemon::SourceEditorConfigDerivation { kind: Some(kind) }
}

fn project_unknown(reason: SourceEditorConfigUnknown) -> daemon::SourceEditorConfigUnknown {
    use daemon::source_editor_config_unknown::Reason;

    let reason = match reason {
        SourceEditorConfigUnknown::UnobservedAncestry => {
            Reason::UnobservedAncestry(daemon::SourceEditorConfigMarker {})
        }
        SourceEditorConfigUnknown::Evaluation(error) => {
            Reason::Evaluation(project_evaluation(error))
        }
    };
    daemon::SourceEditorConfigUnknown {
        reason: Some(reason),
    }
}

fn project_evaluation(error: EditorConfigUnknown) -> daemon::SourceEditorConfigEvaluationUnknown {
    use daemon::source_editor_config_evaluation_unknown::Kind;

    let kind = match error {
        EditorConfigUnknown::InvalidTarget => {
            Kind::InvalidTarget(daemon::SourceEditorConfigMarker {})
        }
        EditorConfigUnknown::InvalidAncestry => {
            Kind::InvalidAncestry(daemon::SourceEditorConfigMarker {})
        }
        EditorConfigUnknown::AboveRepository => {
            Kind::AboveRepository(daemon::SourceEditorConfigMarker {})
        }
        EditorConfigUnknown::Unavailable { directory, reason } => {
            Kind::Unavailable(daemon::SourceEditorConfigUnavailable {
                directory,
                reason: project_unavailable(reason) as i32,
            })
        }
        EditorConfigUnknown::Unsupported {
            directory,
            reason,
            source,
        } => {
            use daemon::SourceEditorConfigParseFailure as Wire;
            let reason = match reason {
                EditorConfigParseFailure::Encoding => Wire::Encoding,
                EditorConfigParseFailure::Line => Wire::Line,
                EditorConfigParseFailure::Glob => Wire::Glob,
                EditorConfigParseFailure::Limit => Wire::Limit,
            };
            Kind::Unsupported(daemon::SourceEditorConfigUnsupported {
                directory,
                reason: reason as i32,
                source: Some(source_ref_to_wire(&source)),
            })
        }
    };
    daemon::SourceEditorConfigEvaluationUnknown { kind: Some(kind) }
}

fn project_unavailable(
    reason: EditorConfigUnavailable,
) -> daemon::SourceEditorConfigUnavailableReason {
    use daemon::SourceEditorConfigUnavailableReason as Wire;

    match reason {
        EditorConfigUnavailable::Unobserved => Wire::Unobserved,
        EditorConfigUnavailable::Excluded => Wire::Excluded,
        EditorConfigUnavailable::Link => Wire::Link,
        EditorConfigUnavailable::NonRegular => Wire::NonRegular,
        EditorConfigUnavailable::Oversized => Wire::Oversized,
        EditorConfigUnavailable::Unreadable => Wire::Unreadable,
        EditorConfigUnavailable::NotAdmitted => Wire::NotAdmitted,
    }
}
