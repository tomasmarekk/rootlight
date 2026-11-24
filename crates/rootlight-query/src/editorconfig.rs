//! Evaluate EditorConfig for one trusted physical path in an immutable generation.
//! The caller supplies directory observations and admitted source bytes.

use std::{collections::BTreeMap, num::NonZeroU32, ops::Range, path::Path};

use rootlight_ids::{FileIdentity, GenerationId, RepositoryId, content_hash, derive_file};
use rootlight_ir::{SourceRef, SourceSpan};
use rootlight_vfs::RelativePath;
use serde::Serialize;

mod cascade;
#[cfg(test)]
mod tests;

pub use cascade::{
    Boundary as EditorConfigBoundary, Choice as EditorConfigChoice,
    Unavailable as EditorConfigUnavailable,
};

/// Immutable source generation shared by the target and config slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorConfigGeneration {
    /// Repository owning the selected target and the admitted config inputs.
    pub repository: RepositoryId,
    /// Generation that authenticated every input.
    pub generation: GenerationId,
}

/// An authenticated directory observation or an explicit lack of authority.
#[derive(Debug, Clone, Copy)]
pub enum EditorConfigSlot<'a> {
    /// Directory observation proved that its config file is absent.
    Absent,
    /// The caller resolved this physical source from the selected generation.
    Present {
        /// Lossless repository-relative path of the exact config file.
        path: &'a RelativePath,
        /// Full-file immutable reference from the selected generation.
        source: &'a SourceRef,
        /// Admitted complete source bytes.
        bytes: &'a [u8],
    },
    /// A complete source input or absence proof is unavailable.
    Unavailable(EditorConfigUnavailable),
}

/// One directory and its observed config slot in root-to-nearest order.
#[derive(Debug, Clone, Copy)]
pub struct EditorConfigAncestor<'a> {
    /// Canonical directory path, or an empty string for the repository root.
    pub directory: &'a str,
    /// Authority for the directory's config slot.
    pub slot: EditorConfigSlot<'a>,
}

/// Immutable source ranges that authorize a written pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorConfigWitness {
    /// Directory containing the admitted configuration file.
    pub directory: String,
    /// Exact bracketed section, omitted for the preamble.
    pub section: Option<SourceRef>,
    /// Written key with its original case.
    pub key: SourceRef,
    /// Written value, including an empty span for an explicitly empty RHS.
    pub value: SourceRef,
}

/// Interpreted value of a winning EditorConfig property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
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

/// Source-backed Core indentation derivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigDerivation {
    /// Missing tab width takes the numeric indentation size.
    TabWidthFromIndentSize,
    /// Missing indentation size takes the tab mode of the indentation style.
    IndentSizeFromIndentStyle,
    /// A tab-mode indent size takes the numeric tab width.
    IndentSizeFromTabWidth {
        /// The source of the tab-mode request.
        tab_request: Box<EditorConfigWitness>,
    },
}

/// A direct winning property, derivation, or tombstone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorConfigProperty {
    /// Interpreted value.
    pub value: EditorConfigValue,
    /// Direct source of the value or its derivation input.
    pub evidence: EditorConfigWitness,
    /// Derivation rule when the value was computed from other written pairs.
    pub derivation: Option<EditorConfigDerivation>,
}

/// Complete settings for the target under the supplied authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditorConfigSettings {
    /// Lowercase property names and the winners of the ordered cascade.
    pub properties: BTreeMap<String, EditorConfigProperty>,
    /// Nearest preamble root control when applicable.
    pub root: Option<EditorConfigWitness>,
}

/// Source interpretation limit or failure in a required admitted configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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

/// Why the query cannot establish a complete cascade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorConfigUnknown {
    /// The physical target cannot be represented exactly in the text glob model.
    InvalidTarget,
    /// Observations do not cover the exact target ancestry in order.
    InvalidAncestry,
    /// Search would extend above a repository-only boundary.
    AboveRepository,
    /// A required slot could not authenticate a complete source or absence.
    Unavailable {
        /// Directory owning the unverified slot.
        directory: String,
        /// Reason that authority is missing.
        reason: EditorConfigUnavailable,
    },
    /// A required, authenticated config cannot be interpreted.
    Unsupported {
        /// Directory owning the config.
        directory: String,
        /// Parser or bounds failure.
        reason: EditorConfigParseFailure,
        /// Immutable range establishing the failure.
        source: Box<SourceRef>,
    },
}

/// Checks a bounded preamble for a valid `root=true` pair.
///
/// This can avoid reading farther ancestors. Complete evaluation still checks the
/// stopping config's source authority and all of its relevant rules.
#[must_use]
pub fn editorconfig_has_root_stop(bytes: &[u8]) -> bool {
    cascade::Program::has_root_stop(bytes)
}

/// Evaluates settings after checking each admitted config against its physical slot.
///
/// The caller must authorize the selected target and obtain all required observations
/// from that same immutable repository generation.
///
/// # Errors
///
/// Returns an explicit unknown state when target, ancestry, or config authority is
/// unavailable or a required config is outside the supported interpretation.
pub fn evaluate_editorconfig(
    target: &RelativePath,
    generation: EditorConfigGeneration,
    ancestry: &[EditorConfigAncestor<'_>],
    boundary: EditorConfigBoundary,
) -> Result<EditorConfigSettings, EditorConfigUnknown> {
    if !RelativePath::parse(Path::new(target.as_str())).is_ok_and(|canonical| &canonical == target)
    {
        return Err(EditorConfigUnknown::InvalidTarget);
    }
    if ancestry.len() > cascade::MAX_ANCESTORS {
        return Err(EditorConfigUnknown::InvalidAncestry);
    }
    let configs: Vec<_> = ancestry
        .iter()
        .map(|ancestor| CheckedConfig::new(*ancestor, generation))
        .collect();
    let checked: Vec<_> = ancestry
        .iter()
        .zip(&configs)
        .map(|(entry, config)| cascade::Ancestor {
            directory: entry.directory,
            slot: config.slot(),
        })
        .collect();
    let sources: BTreeMap<_, _> = ancestry
        .iter()
        .zip(&configs)
        .filter_map(|(entry, config)| config.source().map(|source| (entry.directory, source)))
        .collect();
    let settings = cascade::evaluate(target.as_str(), &checked, boundary)
        .map_err(|error| map_unknown(error, &sources))?;

    let root = settings
        .root
        .map(|root| witness(root, &sources))
        .transpose()?;
    let properties = settings
        .properties
        .into_iter()
        .map(|(key, setting)| {
            let derivation = setting
                .derivation
                .map(|rule| map_derivation(rule, &sources))
                .transpose()?;
            Ok((
                key,
                EditorConfigProperty {
                    value: owned_value(setting.value),
                    evidence: witness(setting.evidence, &sources)?,
                    derivation,
                },
            ))
        })
        .collect::<Result<_, _>>()?;
    Ok(EditorConfigSettings { properties, root })
}

enum CheckedConfig<'a> {
    Absent,
    Unavailable(EditorConfigUnavailable),
    Present(&'a SourceRef, cascade::Program<'a>),
    Unsupported(&'a SourceRef, cascade::ParseError),
}

impl<'a> CheckedConfig<'a> {
    fn new(ancestor: EditorConfigAncestor<'a>, generation: EditorConfigGeneration) -> Self {
        let (path, source, bytes) = match ancestor.slot {
            EditorConfigSlot::Absent => return Self::Absent,
            EditorConfigSlot::Unavailable(reason) => return Self::Unavailable(reason),
            EditorConfigSlot::Present {
                path,
                source,
                bytes,
            } => (path, source, bytes),
        };
        if bytes.len() > cascade::MAX_CONFIG_BYTES {
            return Self::Unavailable(EditorConfigUnavailable::Oversized);
        }
        let expected_path = if ancestor.directory.is_empty() {
            ".editorconfig".to_owned()
        } else {
            format!("{}/.editorconfig", ancestor.directory)
        };
        let span = source.span();
        let file = derive_file(FileIdentity {
            repository: generation.repository,
            path_identity: path.identity_bytes(),
        })
        .id();
        if !RelativePath::parse(Path::new(&expected_path)).is_ok_and(|expected| &expected == path)
            || span.file() != file
            || source.repository() != generation.repository
            || source.generation() != generation.generation
            || span.start_byte() != 0
            || u64::try_from(bytes.len()).ok() != Some(span.end_byte())
            || content_hash(bytes) != source.content_hash()
        {
            return Self::Unavailable(EditorConfigUnavailable::NotAdmitted);
        }
        match cascade::Program::parse(bytes) {
            Ok(program) => Self::Present(source, program),
            Err(error) => Self::Unsupported(source, error),
        }
    }

    fn slot(&self) -> cascade::Slot<'_> {
        match self {
            Self::Absent => cascade::Slot::Absent,
            Self::Unavailable(reason) => cascade::Slot::Unavailable(*reason),
            Self::Present(_, program) => cascade::Slot::Present(program),
            Self::Unsupported(_, error) => cascade::Slot::Unsupported(error),
        }
    }

    fn source(&self) -> Option<&SourceRef> {
        match self {
            Self::Absent | Self::Unavailable(_) => None,
            Self::Present(source, _) | Self::Unsupported(source, _) => Some(source),
        }
    }
}

fn owned_value(value: cascade::Value<'_>) -> EditorConfigValue {
    match value {
        cascade::Value::Choice(choice) => EditorConfigValue::Choice(choice),
        cascade::Value::Boolean(value) => EditorConfigValue::Boolean(value),
        cascade::Value::Columns(value) => EditorConfigValue::Columns(value),
        cascade::Value::Text(text) => EditorConfigValue::Text(text.to_owned()),
        cascade::Value::Unset => EditorConfigValue::Unset,
        cascade::Value::Invalid(text) => EditorConfigValue::Invalid(text.to_owned()),
        cascade::Value::Unsupported(text) => EditorConfigValue::Unsupported(text.to_owned()),
    }
}

fn map_derivation(
    derivation: cascade::Derivation<'_>,
    sources: &BTreeMap<&str, &SourceRef>,
) -> Result<EditorConfigDerivation, EditorConfigUnknown> {
    Ok(match derivation {
        cascade::Derivation::TabWidthFromIndentSize => {
            EditorConfigDerivation::TabWidthFromIndentSize
        }
        cascade::Derivation::IndentSizeFromIndentStyle => {
            EditorConfigDerivation::IndentSizeFromIndentStyle
        }
        cascade::Derivation::IndentSizeFromTabWidth { tab_request } => {
            EditorConfigDerivation::IndentSizeFromTabWidth {
                tab_request: Box::new(witness(tab_request, sources)?),
            }
        }
    })
}

fn map_unknown(
    error: cascade::Unknown<'_>,
    sources: &BTreeMap<&str, &SourceRef>,
) -> EditorConfigUnknown {
    match error {
        cascade::Unknown::InvalidTarget => EditorConfigUnknown::InvalidTarget,
        cascade::Unknown::InvalidAncestry => EditorConfigUnknown::InvalidAncestry,
        cascade::Unknown::AboveRepository => EditorConfigUnknown::AboveRepository,
        cascade::Unknown::Unavailable { directory, reason } => EditorConfigUnknown::Unavailable {
            directory: directory.to_owned(),
            reason,
        },
        cascade::Unknown::Unsupported { directory, error } => {
            let Some(full) = sources.get(directory) else {
                return EditorConfigUnknown::InvalidAncestry;
            };
            let (reason, range) = match error {
                cascade::ParseError::Encoding => (EditorConfigParseFailure::Encoding, None),
                cascade::ParseError::Line(range) => (EditorConfigParseFailure::Line, Some(range)),
                cascade::ParseError::Glob(range) => (EditorConfigParseFailure::Glob, Some(range)),
                cascade::ParseError::Limit(range) => (EditorConfigParseFailure::Limit, Some(range)),
            };
            let source = match range {
                Some(range) => match narrow(full, range) {
                    Ok(source) => source,
                    Err(error) => return error,
                },
                None => (*full).clone(),
            };
            EditorConfigUnknown::Unsupported {
                directory: directory.to_owned(),
                reason,
                source: Box::new(source),
            }
        }
    }
}

fn witness(
    evidence: cascade::Evidence<'_>,
    sources: &BTreeMap<&str, &SourceRef>,
) -> Result<EditorConfigWitness, EditorConfigUnknown> {
    let full = sources
        .get(evidence.directory)
        .ok_or(EditorConfigUnknown::InvalidAncestry)?;
    Ok(EditorConfigWitness {
        directory: evidence.directory.to_owned(),
        section: evidence
            .section
            .map(|section| narrow(full, section))
            .transpose()?,
        key: narrow(full, evidence.key)?,
        value: narrow(full, evidence.value)?,
    })
}

fn narrow(full: &SourceRef, range: Range<usize>) -> Result<SourceRef, EditorConfigUnknown> {
    let start = u64::try_from(range.start).map_err(|_| EditorConfigUnknown::InvalidAncestry)?;
    let end = u64::try_from(range.end).map_err(|_| EditorConfigUnknown::InvalidAncestry)?;
    if end > full.span().end_byte() {
        return Err(EditorConfigUnknown::InvalidAncestry);
    }
    let span = SourceSpan::new(full.span().file(), start, end)
        .map_err(|_| EditorConfigUnknown::InvalidAncestry)?;
    Ok(SourceRef::new(
        full.repository(),
        full.generation(),
        span,
        full.content_hash(),
        None,
    ))
}
