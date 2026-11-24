//! Typed EditorConfig outcomes backed by one immutable source generation.

use std::num::NonZeroU32;

use rootlight_protocol::SOURCE_EDITORCONFIG_PROTOCOL_MINOR;

use super::*;

/// Effective settings or a bounded reason why the settings could not be established.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceEditorConfigResult {
    /// Exact whole-file selector, with an advisory line hint when supplied by the peer.
    pub source: SourceReference,
    /// Repository-relative display path. Treat this and all setting text as untrusted data.
    pub path: String,
    /// Effective settings or explicit uncertainty.
    pub outcome: SourceEditorConfigOutcome,
}

/// Completeness of the effective EditorConfig result.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceEditorConfigOutcome {
    /// The retained inputs establish the cascade.
    Effective {
        /// Winning settings and source evidence.
        settings: Box<EditorConfigSettings>,
    },
    /// The cascade could not be established.
    Unknown {
        /// Closed explanation of the missing authority or interpretation.
        reason: SourceEditorConfigUnknown,
    },
}

/// The explanation for a successful query with unknown settings.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "snake_case")]
pub enum SourceEditorConfigUnknown {
    /// The generation lacks retained ancestry observations.
    UnobservedAncestry,
    /// The evaluator cannot establish a complete cascade from the retained inputs.
    Evaluation(EditorConfigUnknown),
}

/// Effective settings with the evidence that justifies them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditorConfigSettings {
    /// Lowercase property names and their winning values.
    pub properties: BTreeMap<String, EditorConfigProperty>,
    /// Nearest effective preamble root control, when present.
    pub root: Option<EditorConfigWitness>,
}

/// A winning value, derived setting, or explicit removal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditorConfigProperty {
    /// Interpreted value.
    pub value: EditorConfigValue,
    /// Source of the value or of the principal derivation input.
    pub evidence: EditorConfigWitness,
    /// Derivation used for a computed setting.
    pub derivation: Option<EditorConfigDerivation>,
}

/// Immutable source ranges in one retained configuration file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditorConfigWitness {
    /// Repository-relative directory, empty for the repository root.
    pub directory: String,
    /// Bracketed header, absent for the preamble.
    pub section: Option<SourceReference>,
    /// Exact written key.
    pub key: SourceReference,
    /// Exact value, including a zero-width span for an explicitly empty RHS.
    pub value: SourceReference,
}

/// Interpreted value of a winning property.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum EditorConfigValue {
    /// Recognized case-insensitive option.
    Choice(EditorConfigChoice),
    /// Recognized boolean.
    Boolean(bool),
    /// Positive column width.
    Columns(NonZeroU32),
    /// Written text for an open property.
    Text(String),
    /// Explicit removal of an inherited property.
    Unset,
    /// Written spelling outside recognized values.
    Invalid(String),
    /// Numeric spelling outside the supported width range.
    Unsupported(String),
}

/// Recognized case-insensitive option spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EditorConfigChoice {
    /// Space indentation.
    Space,
    /// Tab indentation or an indentation size tied to the tab width.
    Tab,
    /// Line feed.
    Lf,
    /// Carriage return.
    Cr,
    /// Carriage return followed by line feed.
    #[serde(rename = "crlf")]
    CrLf,
    /// ISO-8859-1 encoding.
    Latin1,
    /// UTF-8 encoding.
    #[serde(rename = "utf-8")]
    Utf8,
    /// UTF-8 with a byte-order mark.
    #[serde(rename = "utf-8-bom")]
    Utf8Bom,
    /// Big-endian UTF-16.
    #[serde(rename = "utf-16be")]
    Utf16Be,
    /// Little-endian UTF-16.
    #[serde(rename = "utf-16le")]
    Utf16Le,
}

/// Source-backed indentation derivation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigDerivation {
    /// Missing tab width takes the numeric indentation size.
    TabWidthFromIndentSize,
    /// Missing indentation size takes the tab mode of indentation style.
    IndentSizeFromIndentStyle,
    /// A tab-mode indent size takes the numeric tab width.
    IndentSizeFromTabWidth {
        /// Source of the tab-mode request.
        tab_request: Box<EditorConfigWitness>,
    },
}

/// Why the evaluator could not establish a complete cascade.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigUnknown {
    /// The physical target cannot be represented in the text glob model.
    InvalidTarget,
    /// The observations do not cover the exact target ancestry.
    InvalidAncestry,
    /// The cascade would extend above the retained repository boundary.
    AboveRepository,
    /// A required config slot lacks authenticated source or absence.
    Unavailable {
        /// Directory owning the unverified slot.
        directory: String,
        /// Reason that the slot is unavailable.
        reason: EditorConfigUnavailable,
    },
    /// A required, authenticated config cannot be interpreted.
    Unsupported {
        /// Directory owning the config.
        directory: String,
        /// Interpretation failure.
        reason: EditorConfigParseFailure,
        /// Immutable range establishing the failure.
        source: Box<SourceReference>,
    },
}

/// Why a required config slot is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorConfigUnavailable {
    /// The slot was not observed.
    Unobserved,
    /// Discovery excluded the slot.
    Excluded,
    /// The slot is a link.
    Link,
    /// The slot is not a regular file.
    NonRegular,
    /// The config is too large.
    Oversized,
    /// The config cannot be read.
    Unreadable,
    /// The retained source could not be admitted.
    NotAdmitted,
}

/// Source interpretation failure in a required config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorConfigParseFailure {
    /// Source is not UTF-8.
    Encoding,
    /// Source contains an invalid line.
    Line,
    /// A section glob cannot be interpreted.
    Glob,
    /// A deterministic parser limit was reached.
    Limit,
}

impl Client {
    /// Resolves EditorConfig settings for an immutable whole-file source.
    ///
    /// # Errors
    /// Returns an error for failed source admission, negotiation, transport or response validation.
    pub fn source_editorconfig(
        &self,
        source: &SourceReference,
    ) -> Result<SourceEditorConfigResult, ClientError> {
        self.source_editorconfig_with_options(source, RequestOptions::new())
    }

    /// Resolves EditorConfig settings with explicit transport resource controls.
    ///
    /// # Errors
    /// Returns an error for failed source admission, negotiation, transport or response validation.
    pub fn source_editorconfig_with_options(
        &self,
        source: &SourceReference,
        options: RequestOptions,
    ) -> Result<SourceEditorConfigResult, ClientError> {
        let (response, minor) =
            self.request_with_protocol_and_options(build_request(source)?, options)?;
        parse_response(response, source, options, minor)
    }

    /// Asynchronously resolves EditorConfig settings for an immutable whole-file source.
    ///
    /// # Panics
    /// Panics when polled without Tokio time or I/O drivers.
    ///
    /// # Errors
    /// Returns the same admission and correlation errors as the synchronous request.
    pub async fn source_editorconfig_async_with_options(
        &self,
        source: &SourceReference,
        options: RequestOptions,
    ) -> Result<SourceEditorConfigResult, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(build_request(source)?, options)
            .await?;
        parse_response(response, source, options, minor)
    }
}

fn build_request(
    source: &SourceReference,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if source.start_byte != 0 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::SourceEditorConfig(
        daemon::SourceEditorConfigRequest {
            schema_version: Some(first_slice_schema()),
            source: Some(source_reference_to_wire(source)),
        },
    ))
}

fn parse_response(
    response: daemon::response_envelope::Response,
    selected: &SourceReference,
    options: RequestOptions,
    minor: u32,
) -> Result<SourceEditorConfigResult, ClientError> {
    use daemon::source_editor_config_response::Outcome;

    let daemon::response_envelope::Response::SourceEditorConfig(response) = response else {
        return Err(ClientError::UnexpectedResponse);
    };
    require_first_slice_response_schema(response.schema_version)?;
    if minor < SOURCE_EDITORCONFIG_PROTOCOL_MINOR || response.path.is_empty() {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let source = parse_bound_source(response.source, selected)?;
    // The daemon may canonicalize line hints away; only the byte geometry authenticates the selection.
    if source.file != selected.file
        || source.start_byte != selected.start_byte
        || source.end_byte != selected.end_byte
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let outcome = match response
        .outcome
        .ok_or(ClientError::InvalidResponseCorrelation)?
    {
        Outcome::Effective(settings) => SourceEditorConfigOutcome::Effective {
            settings: Box::new(parse_settings(*settings, selected, options)?),
        },
        Outcome::Unknown(unknown) => SourceEditorConfigOutcome::Unknown {
            reason: parse_unknown(unknown, selected)?,
        },
    };
    Ok(SourceEditorConfigResult {
        source,
        path: response.path,
        outcome,
    })
}

fn parse_bound_source(
    value: Option<daemon::FirstSliceSourceRef>,
    selected: &SourceReference,
) -> Result<SourceReference, ClientError> {
    let source = parse_source_reference_for_scope(
        value.ok_or(ClientError::InvalidResponseCorrelation)?,
        selected.repository,
        selected.generation,
    )
    .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    if source.file == selected.file
        && (source.content_hash != selected.content_hash || source.end_byte > selected.end_byte)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(source)
}

fn parse_settings(
    settings: daemon::SourceEditorConfigSettings,
    selected: &SourceReference,
    options: RequestOptions,
) -> Result<EditorConfigSettings, ClientError> {
    let limit = options
        .effective_budget()
        .map_or(MAX_FIRST_SLICE_BUDGET_RESULTS, |budget| {
            budget.limits().results
        });
    if settings.properties.len() as u64 > limit
        || !settings
            .properties
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }

    let root = settings
        .root
        .map(|root| parse_witness(root, selected, false))
        .transpose()?;
    let mut properties = BTreeMap::new();
    for property in settings.properties {
        if property.name.is_empty() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        properties.insert(
            property.name,
            EditorConfigProperty {
                value: parse_value(property.value)?,
                evidence: parse_witness(
                    property
                        .evidence
                        .ok_or(ClientError::InvalidResponseCorrelation)?,
                    selected,
                    true,
                )?,
                derivation: property
                    .derivation
                    .map(|rule| parse_derivation(rule, selected))
                    .transpose()?,
            },
        );
    }
    Ok(EditorConfigSettings { properties, root })
}

fn parse_witness(
    witness: daemon::SourceEditorConfigWitness,
    selected: &SourceReference,
    section_required: bool,
) -> Result<EditorConfigWitness, ClientError> {
    let key = parse_bound_source(witness.key, selected)?;
    let value = parse_bound_source(witness.value, selected)?;
    if key.start_byte >= key.end_byte
        || key.end_byte > value.start_byte
        || key.file != value.file
        || key.content_hash != value.content_hash
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let section = match (witness.section, section_required) {
        (Some(section), true) => {
            let section = parse_bound_source(Some(section), selected)?;
            if section.file != key.file
                || section.content_hash != key.content_hash
                || section.start_byte >= section.end_byte
                || section.end_byte > key.start_byte
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Some(section)
        }
        (None, false) if value.start_byte < value.end_byte => None,
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    Ok(EditorConfigWitness {
        directory: witness.directory,
        section,
        key,
        value,
    })
}

fn parse_value(
    value: Option<daemon::SourceEditorConfigValue>,
) -> Result<EditorConfigValue, ClientError> {
    use daemon::SourceEditorConfigChoice as WireChoice;
    use daemon::source_editor_config_value::Kind;
    let kind = value
        .and_then(|value| value.kind)
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    Ok(match kind {
        Kind::Choice(choice) => EditorConfigValue::Choice(match WireChoice::try_from(choice) {
            Ok(WireChoice::Space) => EditorConfigChoice::Space,
            Ok(WireChoice::Tab) => EditorConfigChoice::Tab,
            Ok(WireChoice::Lf) => EditorConfigChoice::Lf,
            Ok(WireChoice::Cr) => EditorConfigChoice::Cr,
            Ok(WireChoice::Crlf) => EditorConfigChoice::CrLf,
            Ok(WireChoice::Latin1) => EditorConfigChoice::Latin1,
            Ok(WireChoice::Utf8) => EditorConfigChoice::Utf8,
            Ok(WireChoice::Utf8Bom) => EditorConfigChoice::Utf8Bom,
            Ok(WireChoice::Utf16Be) => EditorConfigChoice::Utf16Be,
            Ok(WireChoice::Utf16Le) => EditorConfigChoice::Utf16Le,
            Ok(WireChoice::Unspecified) | Err(_) => {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        }),
        Kind::Boolean(boolean) => EditorConfigValue::Boolean(boolean),
        Kind::Columns(columns) => EditorConfigValue::Columns(
            NonZeroU32::new(columns).ok_or(ClientError::InvalidResponseCorrelation)?,
        ),
        Kind::Text(text) => EditorConfigValue::Text(text),
        Kind::Unset(_) => EditorConfigValue::Unset,
        Kind::Invalid(text) => EditorConfigValue::Invalid(text),
        Kind::Unsupported(text) => EditorConfigValue::Unsupported(text),
    })
}

fn parse_derivation(
    derivation: daemon::SourceEditorConfigDerivation,
    selected: &SourceReference,
) -> Result<EditorConfigDerivation, ClientError> {
    use daemon::source_editor_config_derivation::Kind;
    match derivation.kind {
        Some(Kind::TabWidthFromIndentSize(_)) => Ok(EditorConfigDerivation::TabWidthFromIndentSize),
        Some(Kind::IndentSizeFromIndentStyle(_)) => {
            Ok(EditorConfigDerivation::IndentSizeFromIndentStyle)
        }
        Some(Kind::IndentSizeFromTabWidth(rule)) => {
            Ok(EditorConfigDerivation::IndentSizeFromTabWidth {
                tab_request: Box::new(parse_witness(
                    rule.tab_request
                        .ok_or(ClientError::InvalidResponseCorrelation)?,
                    selected,
                    true,
                )?),
            })
        }
        None => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_unknown(
    unknown: daemon::SourceEditorConfigUnknown,
    selected: &SourceReference,
) -> Result<SourceEditorConfigUnknown, ClientError> {
    use daemon::SourceEditorConfigParseFailure as WireFailure;
    use daemon::SourceEditorConfigUnavailableReason as WireUnavailable;
    use daemon::source_editor_config_evaluation_unknown::Kind;
    use daemon::source_editor_config_unknown::Reason;

    let reason = match unknown.reason {
        Some(Reason::UnobservedAncestry(_)) => {
            return Ok(SourceEditorConfigUnknown::UnobservedAncestry);
        }
        Some(Reason::Evaluation(reason)) => reason,
        None => return Err(ClientError::InvalidResponseCorrelation),
    };
    Ok(SourceEditorConfigUnknown::Evaluation(match reason.kind {
        Some(Kind::InvalidTarget(_)) => EditorConfigUnknown::InvalidTarget,
        Some(Kind::InvalidAncestry(_)) => EditorConfigUnknown::InvalidAncestry,
        Some(Kind::AboveRepository(_)) => EditorConfigUnknown::AboveRepository,
        Some(Kind::Unavailable(value)) => EditorConfigUnknown::Unavailable {
            directory: value.directory,
            reason: match WireUnavailable::try_from(value.reason) {
                Ok(WireUnavailable::Unobserved) => EditorConfigUnavailable::Unobserved,
                Ok(WireUnavailable::Excluded) => EditorConfigUnavailable::Excluded,
                Ok(WireUnavailable::Link) => EditorConfigUnavailable::Link,
                Ok(WireUnavailable::NonRegular) => EditorConfigUnavailable::NonRegular,
                Ok(WireUnavailable::Oversized) => EditorConfigUnavailable::Oversized,
                Ok(WireUnavailable::Unreadable) => EditorConfigUnavailable::Unreadable,
                Ok(WireUnavailable::NotAdmitted) => EditorConfigUnavailable::NotAdmitted,
                Ok(WireUnavailable::Unspecified) | Err(_) => {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
            },
        },
        Some(Kind::Unsupported(value)) => EditorConfigUnknown::Unsupported {
            directory: value.directory,
            reason: match WireFailure::try_from(value.reason) {
                Ok(WireFailure::Encoding) => EditorConfigParseFailure::Encoding,
                Ok(WireFailure::Line) => EditorConfigParseFailure::Line,
                Ok(WireFailure::Glob) => EditorConfigParseFailure::Glob,
                Ok(WireFailure::Limit) => EditorConfigParseFailure::Limit,
                Ok(WireFailure::Unspecified) | Err(_) => {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
            },
            source: Box::new(parse_bound_source(value.source, selected)?),
        },
        None => return Err(ClientError::InvalidResponseCorrelation),
    }))
}

#[cfg(test)]
mod tests;
