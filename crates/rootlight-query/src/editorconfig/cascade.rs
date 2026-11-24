//! Resolve EditorConfig settings from authenticated ancestry and exact UTF-8 source.
//! Filesystem observations and generation identity belong to the caller.

use std::{collections::BTreeMap, num::NonZeroU32, ops::Range};

use serde::Serialize;

mod glob;

pub(super) const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_SECTIONS: usize = 1024;
const MAX_PAIRS: usize = 8192;
pub(super) const MAX_ANCESTORS: usize = 256;
const MAX_PATH_BYTES: usize = 16 * 1024;

/// A physical half-open UTF-8 byte range in a config's admitted source.
pub(super) type ByteRange = Range<usize>;

/// The physical declaration of an observed setting or root control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Evidence<'a> {
    /// Repository-relative directory containing `.editorconfig`.
    pub(super) directory: &'a str,
    /// Bracketed section header, or no section for a preamble pair.
    pub(super) section: Option<ByteRange>,
    /// Trimmed key range with the original case.
    pub(super) key: ByteRange,
    /// Trimmed value range, empty for an explicitly empty value.
    pub(super) value: ByteRange,
}

/// A recognized case-insensitive value of an EditorConfig property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Choice {
    /// Indentation using spaces.
    Space,
    /// Tabs or an indentation width tied to the tab width.
    Tab,
    /// Line feed.
    Lf,
    /// Carriage return.
    Cr,
    /// Carriage return followed by line feed.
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

impl Choice {
    /// Returns the spelling specified for the recognized property value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Space => "space",
            Self::Tab => "tab",
            Self::Lf => "lf",
            Self::Cr => "cr",
            Self::CrLf => "crlf",
            Self::Latin1 => "latin1",
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16Be => "utf-16be",
            Self::Utf16Le => "utf-16le",
        }
    }
}

/// Interpreted form of the winning pair, including explicit value uncertainty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Value<'a> {
    /// Recognized closed spelling.
    Choice(Choice),
    /// Recognized boolean.
    Boolean(bool),
    /// Positive column count.
    Columns(NonZeroU32),
    /// Text passed through to the consumer of an open property.
    Text(&'a str),
    /// Explicitly removed property. Its declaration shields previous values.
    Unset,
    /// Winning property has a spelling outside the recognized values.
    Invalid(&'a str),
    /// Winning property has a valid width outside the supported numeric range.
    Unsupported(&'a str),
}

/// A Core indentation default derived from one or two declared inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Derivation<'a> {
    /// Missing `tab_width` takes the numeric `indent_size`.
    TabWidthFromIndentSize,
    /// Missing `indent_size` takes the `tab` mode of `indent_style`.
    IndentSizeFromIndentStyle,
    /// Tab-mode `indent_size` takes a numeric `tab_width`.
    IndentSizeFromTabWidth {
        /// Declaration that requested tab-mode indentation.
        tab_request: Evidence<'a>,
    },
}

/// A winning direct pair or derived setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Setting<'a> {
    /// Interpreted winning value.
    pub(super) value: Value<'a>,
    /// Direct declaration or the source of the derived value.
    pub(super) evidence: Evidence<'a>,
    /// Rule and supporting authority, when the setting was derived.
    pub(super) derivation: Option<Derivation<'a>>,
}

/// Complete results within the authenticated ancestry supplied to evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Settings<'a> {
    /// Lowercase property names and their ordered cascade winners or tombstones.
    pub(super) properties: BTreeMap<String, Setting<'a>>,
    /// Nearest preamble `root=true` control when it stopped the search.
    pub(super) root: Option<Evidence<'a>>,
}

/// Reasons when the caller cannot authenticate a directory's config slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unavailable {
    /// The directory scan could not prove presence or absence.
    Unobserved,
    /// Discovery policy excluded the config.
    Excluded,
    /// The config slot is a symlink or reparse point.
    Link,
    /// The config slot is not a regular file.
    NonRegular,
    /// Discovery did not admit source of this size.
    Oversized,
    /// The config file could not be read stably.
    Unreadable,
    /// The config bytes were not admitted or did not authenticate.
    NotAdmitted,
}

/// A config slot already observed by the caller for one exact directory.
#[derive(Debug, Clone, Copy)]
pub(super) enum Slot<'a> {
    /// A complete directory observation proved absence.
    Absent,
    /// Authenticated bytes parsed successfully into ordered rules.
    Present(&'a Program<'a>),
    /// The slot cannot supply negative or positive evidence.
    Unavailable(Unavailable),
    /// A present config cannot be interpreted by this evaluator.
    Unsupported(&'a ParseError),
}

/// One root-to-nearest ancestry slot.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ancestor<'a> {
    /// Repository-relative directory, with an empty string for the repository root.
    pub(super) directory: &'a str,
    /// Observed state of its `.editorconfig` slot.
    pub(super) slot: Slot<'a>,
}

/// Meaning of the oldest directory in the supplied ancestry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    /// The supplied root is only the repository boundary.
    RepositoryRoot,
    /// The caller proved the supplied root reaches the filesystem search boundary.
    FilesystemRoot,
}

/// The cascade cannot yield complete settings under the supplied evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Unknown<'a> {
    /// The target was empty, absolute, traversing, or outside path limits.
    InvalidTarget,
    /// A directory in the exact target ancestry is missing, reordered, or extra.
    InvalidAncestry,
    /// Search can continue above the repository boundary.
    AboveRepository,
    /// A required slot supplied insufficient source authority.
    Unavailable {
        /// Repository-relative config directory.
        directory: &'a str,
        /// Discovery or source authentication reason.
        reason: Unavailable,
    },
    /// A required config could not be parsed within the supported model.
    Unsupported {
        /// Repository-relative config directory.
        directory: &'a str,
        /// Exact source or resource boundary preventing evaluation.
        error: ParseError,
    },
}

/// Why an admitted config could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ParseError {
    /// The bytes are not UTF-8.
    Encoding,
    /// A physical line is outside the EditorConfig line syntax.
    Line(ByteRange),
    /// A section pattern cannot be interpreted unambiguously.
    Glob(ByteRange),
    /// An input exceeded deterministic evaluator limits.
    Limit(ByteRange),
}

#[derive(Debug)]
struct Pair<'a> {
    key: String,
    value: Value<'a>,
    key_range: ByteRange,
    value_range: ByteRange,
}

impl Pair<'_> {
    fn evidence<'a>(&self, directory: &'a str, section: Option<ByteRange>) -> Evidence<'a> {
        Evidence {
            directory,
            section,
            key: self.key_range.clone(),
            value: self.value_range.clone(),
        }
    }
}

#[derive(Debug)]
struct Section<'a> {
    range: ByteRange,
    pattern: glob::Glob,
    pairs: Vec<Pair<'a>>,
}

/// A parsed EditorConfig program that borrows its original source bytes.
#[derive(Debug)]
pub(super) struct Program<'a> {
    root: Option<Pair<'a>>,
    sections: Vec<Section<'a>>,
}

impl<'a> Program<'a> {
    /// Parses ordered rules and their exact written key and value ranges.
    ///
    /// # Errors
    /// Reports invalid UTF-8, malformed or unsupported syntax, or exceeded limits.
    pub(super) fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        Self::parse_config(bytes, false)
    }

    pub(super) fn has_root_stop(bytes: &'a [u8]) -> bool {
        Self::parse_config(bytes, true).is_ok_and(|program| program.root_stop().is_some())
    }

    fn parse_config(bytes: &'a [u8], preamble_only: bool) -> Result<Self, ParseError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ParseError::Limit(0..bytes.len()));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Encoding)?;
        let suffix = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut offset = text.len() - suffix.len();
        let mut program = Self {
            root: None,
            sections: Vec::new(),
        };
        let mut pairs = 0;
        for physical in suffix.split_inclusive('\n') {
            let begin = offset;
            offset += physical.len();
            let line = physical
                .strip_suffix('\n')
                .map_or(physical, |line| line.strip_suffix('\r').unwrap_or(line));
            let full = begin..begin + line.len();
            if line.contains(['\0', '\r']) {
                return Err(ParseError::Line(full));
            }
            let clean = line.trim();
            let start = begin + line.len() - line.trim_start().len();
            if clean.is_empty() || clean.starts_with(['#', ';']) {
                continue;
            }
            if let Some(header) = clean.strip_prefix('[') {
                let range = start..start + clean.len();
                let section = header
                    .strip_suffix(']')
                    .ok_or_else(|| ParseError::Line(range.clone()))?;
                if preamble_only {
                    break;
                }
                if program.sections.len() == MAX_SECTIONS {
                    return Err(ParseError::Limit(range));
                }
                let pattern = glob::Glob::compile(section).map_err(|error| match error {
                    glob::Error::Invalid => ParseError::Glob(range.clone()),
                    glob::Error::Limit => ParseError::Limit(range.clone()),
                })?;
                program.sections.push(Section {
                    range,
                    pattern,
                    pairs: Vec::new(),
                });
                continue;
            }
            let (left, right) = clean
                .split_once('=')
                .ok_or_else(|| ParseError::Line(full.clone()))?;
            let key = left.trim_end();
            let value = right.trim_start();
            if key.is_empty() {
                return Err(ParseError::Line(full));
            }
            pairs += 1;
            if pairs > MAX_PAIRS || key.chars().count() > 1024 || value.chars().count() > 4096 {
                return Err(ParseError::Limit(full));
            }
            let value_start = start + clean.len() - value.len();
            let key_range = start..start + key.len();
            let key = key.to_lowercase();
            let pair = Pair {
                value: interpret(&key, value),
                key,
                key_range,
                value_range: value_start..value_start + value.len(),
            };
            if let Some(section) = program.sections.last_mut() {
                if pair.key != "root" {
                    section.pairs.push(pair);
                }
            } else if pair.key == "root" {
                program.root = Some(pair);
            }
        }
        Ok(program)
    }

    fn root_stop(&self) -> Option<&Pair<'a>> {
        self.root
            .as_ref()
            .filter(|root| root.value == Value::Boolean(true))
    }
}

/// Resolves a repository-relative file through an exact root-to-nearest slot sequence.
///
/// The caller authenticates each slot and its program against the selected generation.
/// A closer root control can make unavailable or unsupported farther slots irrelevant.
///
/// # Errors
/// Returns `Unknown` when complete resolution would require unsupported or unauthenticated input.
pub(super) fn evaluate<'a>(
    target: &str,
    ancestry: &[Ancestor<'a>],
    boundary: Boundary,
) -> Result<Settings<'a>, Unknown<'a>> {
    if target.len() > MAX_PATH_BYTES
        || target.contains('\0')
        || target
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
    {
        return Err(Unknown::InvalidTarget);
    }
    let prefixes = std::iter::once("").chain(
        target
            .match_indices('/')
            .filter_map(|(end, _)| target.get(..end)),
    );
    if ancestry.len() > MAX_ANCESTORS || !prefixes.eq(ancestry.iter().map(|entry| entry.directory))
    {
        return Err(Unknown::InvalidAncestry);
    }
    let mut cutoff = 0;
    let mut root = None;
    for (index, entry) in ancestry.iter().enumerate().rev() {
        match entry.slot {
            Slot::Absent => {}
            Slot::Present(program) => {
                if let Some(pair) = program.root_stop() {
                    cutoff = index;
                    root = Some(pair.evidence(entry.directory, None));
                    break;
                }
            }
            Slot::Unavailable(reason) => {
                return Err(Unknown::Unavailable {
                    directory: entry.directory,
                    reason,
                });
            }
            Slot::Unsupported(error) => {
                return Err(Unknown::Unsupported {
                    directory: entry.directory,
                    error: error.clone(),
                });
            }
        }
    }
    if root.is_none() && boundary == Boundary::RepositoryRoot {
        return Err(Unknown::AboveRepository);
    }
    let mut properties = BTreeMap::new();
    for entry in ancestry.iter().skip(cutoff) {
        let Slot::Present(program) = entry.slot else {
            continue;
        };
        let relative = if entry.directory.is_empty() {
            target
        } else {
            target
                .strip_prefix(entry.directory)
                .and_then(|suffix| suffix.strip_prefix('/'))
                .ok_or(Unknown::InvalidAncestry)?
        };
        for section in &program.sections {
            if section.pattern.matches(relative) {
                for pair in &section.pairs {
                    properties.insert(
                        pair.key.clone(),
                        Setting {
                            value: pair.value,
                            evidence: pair.evidence(entry.directory, Some(section.range.clone())),
                            derivation: None,
                        },
                    );
                }
            }
        }
    }
    derive_indentation(&mut properties);
    Ok(Settings { properties, root })
}

fn interpret<'a>(key: &str, written: &'a str) -> Value<'a> {
    if written.eq_ignore_ascii_case("unset") {
        return Value::Unset;
    }
    let lower = written.to_ascii_lowercase();
    let choice = match (key, lower.as_str()) {
        ("indent_style", "space") => Choice::Space,
        ("indent_style" | "indent_size", "tab") => Choice::Tab,
        ("end_of_line", "lf") => Choice::Lf,
        ("end_of_line", "cr") => Choice::Cr,
        ("end_of_line", "crlf") => Choice::CrLf,
        ("charset", "latin1") => Choice::Latin1,
        ("charset", "utf-8") => Choice::Utf8,
        ("charset", "utf-8-bom") => Choice::Utf8Bom,
        ("charset", "utf-16be") => Choice::Utf16Be,
        ("charset", "utf-16le") => Choice::Utf16Le,
        ("indent_size" | "tab_width", _) => return columns(written),
        ("trim_trailing_whitespace" | "insert_final_newline" | "root", "true") => {
            return Value::Boolean(true);
        }
        ("trim_trailing_whitespace" | "insert_final_newline" | "root", "false") => {
            return Value::Boolean(false);
        }
        ("spelling_language", _) => {
            return if language_tag(written) {
                Value::Text(written)
            } else {
                Value::Invalid(written)
            };
        }
        (
            "indent_style"
            | "end_of_line"
            | "charset"
            | "trim_trailing_whitespace"
            | "insert_final_newline",
            _,
        ) => return Value::Invalid(written),
        _ => return Value::Text(written),
    };
    Value::Choice(choice)
}

fn language_tag(written: &str) -> bool {
    let letters =
        |part: &str| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_alphabetic());
    written.split_once('-').map_or_else(
        || letters(written),
        |(language, region)| letters(language) && letters(region),
    )
}

fn columns(written: &str) -> Value<'_> {
    if written.is_empty() || !written.bytes().all(|byte| byte.is_ascii_digit()) {
        return Value::Invalid(written);
    }
    match written.trim_start_matches('0').parse::<NonZeroU32>() {
        Ok(width) => Value::Columns(width),
        Err(_) if written.bytes().all(|byte| byte == b'0') => Value::Invalid(written),
        Err(_) => Value::Unsupported(written),
    }
}

fn derive_indentation<'a>(properties: &mut BTreeMap<String, Setting<'a>>) {
    if !properties.contains_key("indent_size")
        && let Some(style) = properties.get("indent_style")
        && style.value == Value::Choice(Choice::Tab)
    {
        let implicit = Setting {
            value: style.value,
            evidence: style.evidence.clone(),
            derivation: Some(Derivation::IndentSizeFromIndentStyle),
        };
        properties.insert("indent_size".into(), implicit);
    }
    let Some(indent) = properties.get("indent_size") else {
        return;
    };
    match (indent.value, properties.get("tab_width")) {
        (Value::Columns(_), None) => {
            let implicit = Setting {
                value: indent.value,
                evidence: indent.evidence.clone(),
                derivation: Some(Derivation::TabWidthFromIndentSize),
            };
            properties.insert("tab_width".into(), implicit);
        }
        (Value::Choice(Choice::Tab), Some(tab)) if matches!(tab.value, Value::Columns(_)) => {
            let implicit = Setting {
                value: tab.value,
                evidence: tab.evidence.clone(),
                derivation: Some(Derivation::IndentSizeFromTabWidth {
                    tab_request: indent.evidence.clone(),
                }),
            };
            properties.insert("indent_size".into(), implicit);
        }
        _ => {}
    }
}
