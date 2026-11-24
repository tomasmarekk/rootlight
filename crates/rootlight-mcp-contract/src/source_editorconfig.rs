//! MCP values and source evidence for one physical file's EditorConfig cascade.
//! A successfully executed query can still report that the cascade is unknown.

use std::{collections::BTreeMap, num::NonZeroU32};

use rootlight_ids::{GenerationId, RepositoryId};
use rootlight_ir::SourceRef;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    TrustClassification,
    code_occurrences::same_geometry,
    completeness::{CompletenessState, ContinuationAvailability, ResultCompleteness},
    source_entity::EntityToolResponse,
    vertical::{ContinuationCursor, RequiredNullable, ResponseBudget, UsageSummary},
};

/// Initial immutable-file EditorConfig contract.
pub const SOURCE_EDITORCONFIG_VERSION: &str = "1.0";

/// Exact revision of the EditorConfig MCP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SourceEditorConfigVersion {
    /// Effective file settings contract 1.0.
    #[serde(rename = "1.0")]
    V1_0,
}

/// Selects one complete retained physical file in an explicit generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceEditorConfigInput {
    /// A full-file SourceRef. The retained file must authenticate both hash and exclusive end.
    #[serde(deserialize_with = "deserialize_file_source")]
    #[schemars(extend("allOf" = [{"properties": {"span": {"properties": {"start_byte": {"const": 0}}}}}]))]
    pub source: SourceRef,
    /// Optional lower resource limits for the complete query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<ResponseBudget>,
}

impl SourceEditorConfigInput {
    /// Checks wire geometry for Rust callers. Retained file custody authenticates the end.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.source.span().start_byte() == 0
    }
}

fn deserialize_file_source<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SourceRef, D::Error> {
    let source = SourceRef::deserialize(deserializer)?;
    if source.span().start_byte() != 0 {
        return Err(de::Error::custom(
            "whole-file source must start at byte zero",
        ));
    }
    Ok(source)
}

/// Complete EditorConfig result or source-redacted query error.
pub type SourceEditorConfigOutput =
    EntityToolResponse<SourceEditorConfigEnvelope, SourceEditorConfigVersion>;

/// Generation-bound and complete-or-error execution envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceEditorConfigEnvelope {
    /// Exact tool contract revision.
    pub schema_version: SourceEditorConfigVersion,
    /// Repository owning the selected physical file.
    pub repository: RepositoryId,
    /// Immutable generation containing the target and its configuration evidence.
    pub generation: GenerationId,
    /// Always false for a successful complete-or-error query.
    pub truncated: bool,
    /// Always null because one file's outcome is indivisible.
    pub next_cursor: RequiredNullable<ContinuationCursor>,
    /// Execution completeness, distinct from the available EditorConfig authority.
    pub completeness: ResultCompleteness,
    /// MCP-local resource accounting and final envelope measurements.
    ///
    /// `rows` covers storage examined by MCP. The daemon enforces the request's
    /// storage budget and does not send its examined-row telemetry.
    pub usage: UsageSummary,
    /// The exact physical file and its effective settings or uncertainty.
    pub data: SourceEditorConfigData,
    /// Paths and authored setting values are untrusted repository data.
    pub trust: TrustClassification,
}

impl SourceEditorConfigEnvelope {
    /// Checks the atomic outcome and its generation-bound source witnesses.
    #[must_use]
    pub fn is_valid_for(&self, input: &SourceEditorConfigInput) -> bool {
        input.is_valid()
            && same_geometry(&self.data.source, &input.source)
            && self.repository == input.source.repository()
            && self.generation == input.source.generation()
            && !self.data.path.is_empty()
            && !self.truncated
            && self.next_cursor.0.is_none()
            && self.completeness.state == CompletenessState::Complete
            && self.completeness.limiting_resources.is_empty()
            && self.completeness.continuation == ContinuationAvailability::NotApplicable
            && self.completeness.guidance.is_empty()
            && self.usage.edges == 0
            && self.trust == TrustClassification::UntrustedRepositoryData
            && self.data.outcome.is_bound_to(&input.source)
    }
}

/// Data selected by the generation's immutable full-file source identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceEditorConfigData {
    /// Authenticated whole-file source selection for the target.
    pub source: SourceRef,
    /// Repository-relative display path of the target.
    pub path: String,
    /// Effective cascade or an explicit reason that it cannot be established.
    pub outcome: SourceEditorConfigOutcome,
}

/// Whether authoritative inputs establish the selected file's settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub enum SourceEditorConfigOutcome {
    /// The sealed inputs prove the complete cascade, which may be empty.
    Effective {
        /// Winning properties and the declarations that justify them.
        settings: Box<EditorConfigSettings>,
    },
    /// The sealed inputs do not establish the cascade.
    Unknown {
        /// The exact class of unavailable or unsupported source authority.
        reason: SourceEditorConfigUnknown,
    },
}

impl SourceEditorConfigOutcome {
    fn is_bound_to(&self, target: &SourceRef) -> bool {
        match self {
            Self::Effective { settings } => {
                settings.root.0.as_ref().is_none_or(|root| {
                    root.section.0.is_none()
                        && root.value.span().start_byte() < root.value.span().end_byte()
                        && root.is_bound_to(target)
                }) && settings.properties.values().all(|property| {
                    property.evidence.section.0.is_some()
                        && property.evidence.is_bound_to(target)
                        && match &property.derivation.0 {
                            Some(EditorConfigDerivation::IndentSizeFromTabWidth {
                                tab_request,
                            }) => {
                                tab_request.section.0.is_some() && tab_request.is_bound_to(target)
                            }
                            _ => true,
                        }
                })
            }
            Self::Unknown {
                reason:
                    SourceEditorConfigUnknown::Evaluation(EditorConfigUnknown::Unsupported {
                        source,
                        ..
                    }),
            } => source_is_bound_to(source, target),
            Self::Unknown { .. } => true,
        }
    }
}

/// Stable uncertainty for a valid whole-file request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    deny_unknown_fields,
    tag = "kind",
    content = "details",
    rename_all = "snake_case"
)]
pub enum SourceEditorConfigUnknown {
    /// This generation has no retained directory observations.
    UnobservedAncestry,
    /// The evaluator identified an unavailable or unsupported applicable input.
    Evaluation(EditorConfigUnknown),
}

/// Why available generation evidence could not establish the complete cascade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigUnknown {
    /// The target cannot be represented exactly in the text glob model.
    InvalidTarget,
    /// The known observations do not cover the exact ancestry in order.
    InvalidAncestry,
    /// Search can continue above the observed repository root.
    AboveRepository,
    /// A required directory slot did not authenticate a config or an absence.
    Unavailable {
        /// Repository-relative directory, empty at the repository root.
        directory: String,
        /// Reason authority is missing.
        reason: EditorConfigUnavailable,
    },
    /// A required authenticated config could not be interpreted.
    Unsupported {
        /// Repository-relative directory, empty at the repository root.
        directory: String,
        /// Interpretation failure.
        reason: EditorConfigParseFailure,
        /// Exact retained config field or full config supporting the failure.
        source: SourceRef,
    },
}

/// Reasons why one required directory slot could not supply authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EditorConfigUnavailable {
    /// The directory walk could not establish presence or absence.
    Unobserved,
    /// Discovery policy excluded the config.
    Excluded,
    /// The config slot is a link or reparse point.
    Link,
    /// The config slot is not a regular file.
    NonRegular,
    /// The config was too large to admit.
    Oversized,
    /// The config could not be read stably.
    Unreadable,
    /// The config lacked authenticated admitted bytes.
    NotAdmitted,
}

/// Source interpretation failure in one required authenticated config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EditorConfigParseFailure {
    /// The config is not UTF-8.
    Encoding,
    /// A line could not be interpreted.
    Line,
    /// A section glob could not be interpreted.
    Glob,
    /// A deterministic parsing bound was reached.
    Limit,
}

/// Effective properties and the root control limiting ancestor search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditorConfigSettings {
    /// Lowercase property names and their winners or explicit removals.
    pub properties: BTreeMap<String, EditorConfigProperty>,
    /// Nearest applicable preamble `root=true` declaration.
    pub root: RequiredNullable<EditorConfigWitness>,
}

/// A direct winner, derived setting, or explicit removal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditorConfigProperty {
    /// Interpreted value or explicit value uncertainty.
    pub value: EditorConfigValue,
    /// Direct declaration or source input of a derived value.
    pub evidence: EditorConfigWitness,
    /// Core rule when the value was derived.
    pub derivation: RequiredNullable<EditorConfigDerivation>,
}

/// Exact fields from one authenticated configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditorConfigWitness {
    /// Repository-relative directory holding the configuration file.
    pub directory: String,
    /// Bracketed section range, absent for preamble control.
    pub section: RequiredNullable<SourceRef>,
    /// Exact written property key.
    pub key: SourceRef,
    /// Exact written value. An empty right-hand side has an empty byte range.
    pub value: SourceRef,
}

impl EditorConfigWitness {
    fn is_bound_to(&self, target: &SourceRef) -> bool {
        let matches_key = |source: &SourceRef| {
            source_is_bound_to(source, target)
                && source.span().file() == self.key.span().file()
                && source.content_hash() == self.key.content_hash()
        };
        source_is_bound_to(&self.key, target)
            && self.key.span().start_byte() < self.key.span().end_byte()
            && matches_key(&self.value)
            && self.key.span().end_byte() <= self.value.span().start_byte()
            && self.section.0.as_ref().is_none_or(|section| {
                matches_key(section)
                    && section.span().start_byte() < section.span().end_byte()
                    && section.span().end_byte() <= self.key.span().start_byte()
            })
    }
}

fn source_is_bound_to(source: &SourceRef, target: &SourceRef) -> bool {
    source.repository() == target.repository()
        && source.generation() == target.generation()
        && (source.span().file() != target.span().file()
            || (source.content_hash() == target.content_hash()
                && source.span().end_byte() <= target.span().end_byte()))
}

/// Interpreted EditorConfig value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    deny_unknown_fields,
    tag = "kind",
    content = "value",
    rename_all = "snake_case"
)]
pub enum EditorConfigValue {
    /// Recognized case-insensitive option.
    Choice(EditorConfigChoice),
    /// Recognized boolean.
    Boolean(bool),
    /// Positive column width.
    Columns(NonZeroU32),
    /// Text preserved for a consumer-defined property.
    Text(String),
    /// Explicit removal of an inherited setting.
    Unset,
    /// Written spelling outside the property's recognized values.
    Invalid(String),
    /// Valid numeric spelling outside the supported width range.
    Unsupported(String),
}

/// Recognized EditorConfig value using its canonical spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EditorConfigChoice {
    /// Spaces for indentation.
    Space,
    /// Tabs or tab-width-based indentation.
    Tab,
    /// Line feed.
    Lf,
    /// Carriage return.
    Cr,
    /// Carriage return and line feed.
    #[serde(rename = "crlf")]
    CrLf,
    /// ISO-8859-1.
    Latin1,
    /// UTF-8.
    #[serde(rename = "utf-8")]
    Utf8,
    /// UTF-8 with a byte order mark.
    #[serde(rename = "utf-8-bom")]
    Utf8Bom,
    /// Big-endian UTF-16.
    #[serde(rename = "utf-16be")]
    Utf16Be,
    /// Little-endian UTF-16.
    #[serde(rename = "utf-16le")]
    Utf16Le,
}

/// A Core indentation default with an extra witness when two inputs are required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigDerivation {
    /// Missing tab width takes the numeric indentation size.
    TabWidthFromIndentSize,
    /// Missing indentation size takes the tab mode from the indentation style.
    IndentSizeFromIndentStyle,
    /// A tab-mode indent size takes the numeric tab width.
    IndentSizeFromTabWidth {
        /// Declaration requesting tab-mode indentation size.
        tab_request: Box<EditorConfigWitness>,
    },
}

#[cfg(test)]
mod tests;
