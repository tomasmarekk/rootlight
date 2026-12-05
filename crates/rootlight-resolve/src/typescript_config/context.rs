//! Configuration bytes become lookup evidence only after joining current files.
//! Missing, malformed and competing configurations retain occupancy so they
//! cannot silently expose a less specific mapping from a parent directory.

use std::{borrow::Cow, collections::BTreeMap};

use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FileId, content_hash};
use rootlight_ir::{FileRecord, NormalizedIrDocument, SourceRef};
use serde::{Deserialize, Deserializer, de};

use super::{Pattern, jsonc_bytes, normalize_path};
use crate::{ResolutionError, engine::ResolutionWorkBudget};

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_CONFIGS: usize = 128;
const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const MAX_PATHS: usize = 128;
const MAX_CONFIG_DEPTH: usize = 16;

/// Failure available only from the additive configured-import API.
#[derive(Debug)]
#[non_exhaustive]
pub enum TypeScriptConfigError {
    /// Bytes or their full physical identity differ from the current indexed file.
    SourceIdentity,
    /// Bounded configuration input or owned workspace could not be admitted.
    Limit,
    /// An unchanged normalized resolver, cancellation or work-budget failure.
    Resolution(ResolutionError),
}

impl From<ResolutionError> for TypeScriptConfigError {
    fn from(error: ResolutionError) -> Self {
        Self::Resolution(error)
    }
}

impl std::fmt::Display for TypeScriptConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SourceIdentity => {
                formatter.write_str("typescript configuration source identity differs")
            }
            Self::Limit => formatter.write_str("typescript configuration input exceeds limits"),
            Self::Resolution(error) => std::fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for TypeScriptConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolution(error) => Some(error),
            Self::SourceIdentity | Self::Limit => None,
        }
    }
}

/// Captured bytes for an indexed tsconfig; construction conveys no lookup proof.
#[derive(Debug, Clone, Copy)]
pub struct TypeScriptConfigInput<'a> {
    file: FileId,
    bytes: &'a [u8],
}

impl<'a> TypeScriptConfigInput<'a> {
    /// Maximum borrowed source entries admitted before input-vector allocation.
    pub const MAX_INPUTS: usize = MAX_CONFIGS;

    /// Associates bytes with a file; resolution authenticates current identity.
    #[must_use]
    pub const fn new(file: FileId, bytes: &'a [u8]) -> Self {
        Self { file, bytes }
    }

    /// Selects configuration source categories without asserting project selection.
    #[must_use]
    pub fn accepts(file: &FileRecord) -> bool {
        file.path.rsplit('/').next() == Some("tsconfig.json")
    }

    /// Returns the conservative logical workspace admission for bounded parsing.
    ///
    /// The host reserves this before resolution. It is not heap enforcement.
    /// No source is copied or parsed by this calculation.
    ///
    /// # Errors
    /// Returns a typed context limit when count/bytes exceed the source envelope.
    pub fn workspace_bytes(
        inputs: &[Self],
        document: &NormalizedIrDocument,
    ) -> Result<u64, TypeScriptConfigError> {
        let total = input_bytes(inputs)?;
        let mut metadata = 0_usize;
        let mut count = 0_usize;
        for file in document.files.iter().filter(|file| Self::accepts(file)) {
            count = count.checked_add(1).ok_or(ResolutionError::CountOverflow)?;
            if count > MAX_CONFIGS || file.path.len() > 4096 {
                return Err(TypeScriptConfigError::Limit);
            }
            metadata = metadata
                .checked_add(file.path.len())
                .and_then(|bytes| bytes.checked_add(8192))
                .ok_or(ResolutionError::CountOverflow)?;
        }
        let inventory = document
            .files
            .iter()
            .filter(|file| file.language == "typescript")
            .count()
            .checked_mul(256)
            .and_then(|bytes| {
                bytes.checked_add(
                    document
                        .entities
                        .iter()
                        .filter(|entity| {
                            entity.language == "typescript"
                                && entity.kind == rootlight_ir::EntityKind::Module
                        })
                        .count()
                        .checked_mul(128)?,
                )
            })
            .ok_or(ResolutionError::CountOverflow)?;
        let imports = document
            .extensions
            .iter()
            .filter(|extension| {
                extension.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
            })
            .count();
        total
            .checked_mul(64)
            .and_then(|bytes| bytes.checked_add(metadata))
            .and_then(|bytes| bytes.checked_add(inputs.len().checked_mul(8192)?))
            .and_then(|bytes| bytes.checked_add(inventory))
            .and_then(|bytes| bytes.checked_add(imports.checked_mul(512 + MAX_CONFIG_DEPTH * 256)?))
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(TypeScriptConfigError::Resolution(
                ResolutionError::CountOverflow,
            ))
    }
}

fn input_bytes(inputs: &[TypeScriptConfigInput<'_>]) -> Result<usize, TypeScriptConfigError> {
    if inputs.len() > MAX_CONFIGS {
        return Err(TypeScriptConfigError::Limit);
    }
    inputs.iter().try_fold(0_usize, |total, input| {
        if input.bytes.len() > MAX_CONFIG_BYTES {
            return Err(TypeScriptConfigError::Limit);
        }
        total
            .checked_add(input.bytes.len())
            .filter(|bytes| *bytes <= MAX_TOTAL_BYTES)
            .ok_or(TypeScriptConfigError::Limit)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    MissingSource,
    Duplicate,
    Malformed,
    Unsupported,
}

enum State {
    Ready(DeclaredConfig),
    Refused(Refusal),
}

struct DeclaredConfig {
    directory: String,
    base_url: Option<String>,
    aliases: Option<Vec<(Pattern, Vec<Pattern>)>>,
    parent: Option<String>,
}

struct Entry {
    source: Option<SourceRef>,
    state: State,
}

pub(crate) enum Selection<'a> {
    NoConfig,
    Refused(Refusal),
    NoMapping,
    Mapped {
        source: &'a SourceRef,
        ancestors: Vec<SourceRef>,
        pattern: String,
        candidates: Vec<String>,
    },
}

pub(crate) struct Configurations {
    entries: BTreeMap<String, Entry>,
    digest: ContentHash,
}

impl Configurations {
    pub(crate) fn build(
        files: &BTreeMap<FileId, &FileRecord>,
        inputs: &[TypeScriptConfigInput<'_>],
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Self, TypeScriptConfigError> {
        input_bytes(inputs)?;
        let mut captured = BTreeMap::new();
        for input in inputs {
            cancellation.check().map_err(ResolutionError::from)?;
            work.consume()?;
            let file = files
                .get(&input.file)
                .copied()
                .ok_or(TypeScriptConfigError::SourceIdentity)?;
            if !TypeScriptConfigInput::accepts(file)
                || u64::try_from(input.bytes.len()).ok() != Some(file.byte_length)
                || content_hash(input.bytes) != file.content_hash
            {
                return Err(TypeScriptConfigError::SourceIdentity);
            }
            for _ in input.bytes.chunks(4096) {
                cancellation.check().map_err(ResolutionError::from)?;
                work.consume()?;
            }
            let source = file.evidence.source.as_ref().filter(|source| {
                source.repository() == file.repository
                    && source.generation() == file.generation
                    && source.content_hash() == file.content_hash
                    && source.span().file() == file.id
                    && source.span().start_byte() == 0
                    && source.span().end_byte() == file.byte_length
            });
            if source.is_none() {
                return Err(TypeScriptConfigError::SourceIdentity);
            }
            captured
                .entry(input.file)
                .and_modify(|bytes| *bytes = None)
                .or_insert(Some(input.bytes));
        }
        let mut entries = BTreeMap::new();
        let mut fingerprint = Vec::new();
        fingerprint
            .try_reserve_exact(
                files
                    .len()
                    .min(MAX_CONFIGS)
                    .checked_mul(169)
                    .ok_or(ResolutionError::CountOverflow)?,
            )
            .map_err(|_| TypeScriptConfigError::Limit)?;
        let mut config_count = 0_usize;
        for file in files.values().copied() {
            cancellation.check().map_err(ResolutionError::from)?;
            work.consume()?;
            if !TypeScriptConfigInput::accepts(file) {
                continue;
            }
            config_count = config_count
                .checked_add(1)
                .ok_or(ResolutionError::CountOverflow)?;
            if config_count > MAX_CONFIGS || file.path.len() > 4096 {
                return Err(TypeScriptConfigError::Limit);
            }
            fingerprint.extend_from_slice(content_hash(file.path.as_bytes()).as_bytes());
            fingerprint.extend_from_slice(file.id.as_bytes());
            fingerprint.extend_from_slice(file.content_hash.as_bytes());
            let source = file.evidence.source.clone();
            let state = match captured.get(&file.id) {
                None => State::Refused(Refusal::MissingSource),
                Some(None) => State::Refused(Refusal::Duplicate),
                Some(Some(bytes)) => parse(&file.path, bytes, work, cancellation)?,
            };
            let mut path = String::new();
            path.try_reserve_exact(file.path.len())
                .map_err(|_| TypeScriptConfigError::Limit)?;
            path.push_str(&file.path);
            entries
                .entry(path)
                .and_modify(|entry: &mut Entry| {
                    entry.state = State::Refused(Refusal::Duplicate);
                })
                .or_insert(Entry { source, state });
        }
        for (path, entry) in &entries {
            cancellation.check().map_err(ResolutionError::from)?;
            fingerprint.extend_from_slice(content_hash(path.as_bytes()).as_bytes());
            if let Some(source) = &entry.source {
                fingerprint.extend_from_slice(source.span().file().as_bytes());
                fingerprint.extend_from_slice(source.content_hash().as_bytes());
            }
            fingerprint.push(match &entry.state {
                State::Ready(_) => 0,
                State::Refused(Refusal::MissingSource) => 1,
                State::Refused(Refusal::Duplicate) => 2,
                State::Refused(Refusal::Malformed) => 3,
                State::Refused(Refusal::Unsupported) => 4,
            });
        }
        Ok(Self {
            entries,
            digest: content_hash(&fingerprint),
        })
    }

    pub(crate) const fn digest(&self) -> ContentHash {
        self.digest
    }

    pub(crate) fn select(
        &self,
        importer: &str,
        module: &str,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Selection<'_>, TypeScriptConfigError> {
        if module.starts_with('.')
            || module.starts_with('/')
            || module.ends_with('/')
            || module.ends_with("/.")
            || module.ends_with("/..")
            || module.contains(['\\', ':', '\0'])
        {
            return Ok(Selection::NoMapping);
        }
        let mut selected: Option<(&str, &Entry)> = None;
        for (path, entry) in &self.entries {
            cancellation.check().map_err(ResolutionError::from)?;
            work.consume()?;
            let directory = path.rsplit_once('/').map_or("", |(parent, _)| parent);
            if !directory.is_empty()
                && !importer
                    .strip_prefix(directory)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                continue;
            }
            if selected.is_none_or(|(previous, _)| {
                directory.len()
                    > previous
                        .rsplit_once('/')
                        .map_or(0, |(parent, _)| parent.len())
            }) {
                selected = Some((path, entry));
            }
        }
        let Some((selected_path, entry)) = selected else {
            return Ok(Selection::NoConfig);
        };
        if let State::Refused(reason) = &entry.state {
            return Ok(Selection::Refused(*reason));
        }
        let Some(source) = entry.source.as_ref() else {
            return Ok(Selection::Refused(Refusal::MissingSource));
        };
        let mut chain: [Option<(&str, &Entry)>; MAX_CONFIG_DEPTH] = [None; MAX_CONFIG_DEPTH];
        let mut count = 0;
        let mut current = (selected_path, entry);
        let mut base_url = None;
        let mut paths = None;
        loop {
            cancellation.check().map_err(ResolutionError::from)?;
            work.consume_many((1 + current.0.len().div_ceil(64)) * (count + 1))?;
            if chain[..count]
                .iter()
                .flatten()
                .any(|(path, _)| *path == current.0)
            {
                return Ok(Selection::Refused(Refusal::Unsupported));
            }
            if count == MAX_CONFIG_DEPTH {
                return Err(TypeScriptConfigError::Limit);
            }
            let config = match &current.1.state {
                State::Ready(config) => config,
                State::Refused(reason) => return Ok(Selection::Refused(*reason)),
            };
            let Some(current_source) = current.1.source.as_ref() else {
                return Ok(Selection::Refused(Refusal::MissingSource));
            };
            if current_source.repository() != source.repository()
                || current_source.generation() != source.generation()
            {
                return Err(TypeScriptConfigError::SourceIdentity);
            }
            chain[count] = Some(current);
            count += 1;
            if base_url.is_none() {
                base_url = config.base_url.as_deref();
            }
            if paths.is_none() {
                paths = config
                    .aliases
                    .as_ref()
                    .map(|aliases| (aliases, config.directory.as_str()));
            }
            let Some(parent) = config.parent.as_deref() else {
                break;
            };
            let Some(parent_entry) = self.entries.get(parent) else {
                return Ok(Selection::Refused(Refusal::MissingSource));
            };
            current = (parent, parent_entry);
        }
        let Some((aliases, directory)) = paths else {
            return Ok(Selection::NoMapping);
        };
        for (pattern, targets) in aliases {
            cancellation.check().map_err(ResolutionError::from)?;
            let inspected = pattern
                .prefix
                .len()
                .checked_add(pattern.suffix.len())
                .and_then(|bytes| bytes.checked_add(module.len()))
                .ok_or(ResolutionError::CountOverflow)?;
            work.consume_many(
                inspected
                    .div_ceil(64)
                    .checked_add(1)
                    .ok_or(ResolutionError::CountOverflow)?,
            )?;
            let Some(capture) = pattern.capture(module) else {
                continue;
            };
            for (other, _) in aliases {
                cancellation.check().map_err(ResolutionError::from)?;
                work.consume()?;
                if pattern.wildcard
                    && other.wildcard
                    && pattern.prefix.len() == other.prefix.len()
                    && (pattern.prefix != other.prefix || pattern.suffix != other.suffix)
                    && other.capture(module).is_some()
                {
                    return Ok(Selection::Refused(Refusal::Unsupported));
                }
            }
            // TypeScript merges options before choosing baseUrl or the paths owner's directory.
            let base = base_url.unwrap_or(directory);
            let mut candidates = Vec::new();
            candidates
                .try_reserve_exact(targets.len())
                .map_err(|_| TypeScriptConfigError::Limit)?;
            for target in targets {
                // An absent or empty source star does not authorize deleting a target star.
                if target.wildcard && (!pattern.wildcard || capture.is_empty()) {
                    return Ok(Selection::Refused(Refusal::Unsupported));
                }
                let expanded_len = target
                    .prefix
                    .len()
                    .checked_add(target.suffix.len())
                    .and_then(|bytes| {
                        bytes.checked_add(if target.wildcard { capture.len() } else { 0 })
                    })
                    .ok_or(ResolutionError::CountOverflow)?;
                work.consume_many(
                    expanded_len
                        .div_ceil(64)
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?,
                )?;
                if expanded_len > 4096 {
                    return Ok(Selection::Refused(Refusal::Unsupported));
                }
                let expanded = target.expand(capture);
                let Some(path) = normalize_path(base, &expanded) else {
                    return Ok(Selection::Refused(Refusal::Unsupported));
                };
                candidates.push(path);
            }
            let pattern = if pattern.wildcard {
                format!("{}*{}", pattern.prefix, pattern.suffix)
            } else {
                pattern.prefix.clone()
            };
            let mut ancestors = Vec::new();
            ancestors
                .try_reserve_exact(count - 1)
                .map_err(|_| TypeScriptConfigError::Limit)?;
            for (_, ancestor) in chain[1..count].iter().flatten() {
                ancestors.push(
                    ancestor
                        .source
                        .as_ref()
                        .ok_or(TypeScriptConfigError::SourceIdentity)?
                        .clone(),
                );
            }
            return Ok(Selection::Mapped {
                source,
                ancestors,
                pattern,
                candidates,
            });
        }
        // BaseUrl-only/package lookup is deliberately outside this paths slice.
        Ok(Selection::NoMapping)
    }
}

#[derive(Deserialize)]
struct CheckedConfig {
    #[serde(
        default,
        rename = "compilerOptions",
        deserialize_with = "optional_options"
    )]
    compiler_options: Option<CheckedOptions>,
    #[serde(default)]
    extends: Parent,
    #[serde(default, deserialize_with = "present")]
    references: bool,
}

#[derive(Default, Deserialize)]
struct CheckedOptions {
    #[serde(default, rename = "baseUrl", deserialize_with = "optional_base_url")]
    base_url: Option<String>,
    #[serde(default, deserialize_with = "optional_paths")]
    paths: Option<UniquePaths>,
    #[serde(default, rename = "moduleSuffixes", deserialize_with = "present")]
    module_suffixes: bool,
}

#[derive(Default)]
enum Parent {
    #[default]
    Absent,
    Path(String),
    Unsupported,
}

impl<'de> Deserialize<'de> for Parent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(path) => Self::Path(path),
            _ => Self::Unsupported,
        })
    }
}

fn optional_options<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<CheckedOptions>, D::Error> {
    CheckedOptions::deserialize(deserializer).map(Some)
}

fn optional_base_url<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn optional_paths<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<UniquePaths>, D::Error> {
    UniquePaths::deserialize(deserializer).map(Some)
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    de::IgnoredAny::deserialize(deserializer).map(|_| true)
}

struct UniquePaths {
    values: Vec<(String, Vec<String>)>,
    limit: bool,
    duplicate: bool,
}

impl<'de> Deserialize<'de> for UniquePaths {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = UniquePaths;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bounded map of unique paths patterns")
            }
            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut paths: Vec<(String, Vec<String>)> = Vec::new();
                while let Some((key, values)) = map.next_entry::<String, Vec<String>>()? {
                    let duplicate = paths.iter().any(|(old, _)| *old == key);
                    let limit = paths.len() >= MAX_PATHS || paths.try_reserve(1).is_err();
                    if limit || duplicate {
                        while map
                            .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                            .is_some()
                        {}
                        return Ok(UniquePaths {
                            values: paths,
                            limit,
                            duplicate,
                        });
                    }
                    paths.push((key, values));
                }
                Ok(UniquePaths {
                    values: paths,
                    limit: false,
                    duplicate: false,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

fn parse(
    path: &str,
    bytes: &[u8],
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<State, TypeScriptConfigError> {
    cancellation.check().map_err(ResolutionError::from)?;
    work.consume_many(
        bytes
            .len()
            .div_ceil(64)
            .checked_add(1)
            .ok_or(ResolutionError::CountOverflow)?,
    )?;
    let Some(text) = text(bytes)? else {
        return Ok(State::Refused(Refusal::Malformed));
    };
    let Some(normalized) = jsonc_bytes(text.as_bytes()) else {
        return Ok(State::Refused(Refusal::Malformed));
    };
    let Ok(checked) = serde_json::from_slice::<CheckedConfig>(&normalized) else {
        return Ok(State::Refused(Refusal::Malformed));
    };
    if checked
        .compiler_options
        .as_ref()
        .and_then(|options| options.paths.as_ref())
        .is_some_and(|paths| paths.limit)
    {
        return Err(TypeScriptConfigError::Limit);
    }
    if checked
        .compiler_options
        .as_ref()
        .and_then(|options| options.paths.as_ref())
        .is_some_and(|paths| paths.duplicate)
    {
        return Ok(State::Refused(Refusal::Duplicate));
    }
    if checked.references {
        return Ok(State::Refused(Refusal::Unsupported));
    }
    let options = checked.compiler_options.unwrap_or_default();
    if options.module_suffixes {
        return Ok(State::Refused(Refusal::Unsupported));
    }
    let directory = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    if normalize_path("", directory).as_deref() != Some(directory)
        || options
            .base_url
            .as_ref()
            .is_some_and(|base| normalize_path(directory, base).is_none())
    {
        return Ok(State::Refused(Refusal::Unsupported));
    }
    let parent = match checked.extends {
        Parent::Absent => None,
        Parent::Path(parent)
            if (parent.starts_with("./") || parent.starts_with("../"))
                && parent.len() <= 4096
                && !parent.contains(['\\', ':', '\0', '$', '{', '}']) =>
        {
            let Some(parent) = normalize_path(directory, &parent) else {
                return Ok(State::Refused(Refusal::Unsupported));
            };
            if parent.rsplit('/').next() != Some("tsconfig.json") {
                return Ok(State::Refused(Refusal::Unsupported));
            }
            Some(parent)
        }
        _ => return Ok(State::Refused(Refusal::Unsupported)),
    };
    for (pattern, targets) in options.paths.iter().flat_map(|paths| &paths.values) {
        cancellation.check().map_err(ResolutionError::from)?;
        work.consume()?;
        if pattern.len() > 4096
            || targets.iter().any(|target| target.len() > 4096)
            || Pattern::parse(pattern).is_none()
            || targets.len() != 1
            || targets.iter().any(|target| {
                Pattern::parse(target).is_none()
                    || target.ends_with('/')
                    || target.ends_with("/.")
                    || target.ends_with("/..")
            })
        {
            return Ok(State::Refused(Refusal::Unsupported));
        }
    }
    let mut aliases = if let Some(paths) = options.paths {
        let mut aliases = Vec::new();
        aliases
            .try_reserve_exact(paths.values.len())
            .map_err(|_| TypeScriptConfigError::Limit)?;
        for (pattern, targets) in paths.values {
            let Some(pattern) = Pattern::parse(&pattern) else {
                return Ok(State::Refused(Refusal::Unsupported));
            };
            let mut parsed_targets = Vec::new();
            parsed_targets
                .try_reserve_exact(targets.len())
                .map_err(|_| TypeScriptConfigError::Limit)?;
            for target in targets {
                let Some(target) = Pattern::parse(&target) else {
                    return Ok(State::Refused(Refusal::Unsupported));
                };
                parsed_targets.push(target);
            }
            aliases.push((pattern, parsed_targets));
        }
        Some(aliases)
    } else {
        None
    };
    if let Some(aliases) = &mut aliases {
        aliases.sort_by(|(left, _), (right, _)| {
            right
                .specificity()
                .cmp(&left.specificity())
                .then_with(|| left.prefix.cmp(&right.prefix))
        });
    }
    let mut owned_directory = String::new();
    owned_directory
        .try_reserve_exact(directory.len())
        .map_err(|_| TypeScriptConfigError::Limit)?;
    owned_directory.push_str(directory);
    let parsed = DeclaredConfig {
        directory: owned_directory,
        base_url: options
            .base_url
            .as_ref()
            .and_then(|base| normalize_path(directory, base)),
        aliases,
        parent,
    };
    cancellation.check().map_err(ResolutionError::from)?;
    Ok(State::Ready(parsed))
}

fn text(bytes: &[u8]) -> Result<Option<Cow<'_, str>>, TypeScriptConfigError> {
    let (little, body) = match bytes {
        [0xff, 0xfe, body @ ..] => (true, body),
        [0xfe, 0xff, body @ ..] => (false, body),
        [0xef, 0xbb, 0xbf, body @ ..] => {
            return Ok(std::str::from_utf8(body).ok().map(Cow::Borrowed));
        }
        _ => return Ok(std::str::from_utf8(bytes).ok().map(Cow::Borrowed)),
    };
    let (pairs, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return Ok(None);
    }
    let mut decoded = String::new();
    decoded
        .try_reserve_exact(
            body.len()
                .checked_mul(2)
                .ok_or(ResolutionError::CountOverflow)?,
        )
        .map_err(|_| TypeScriptConfigError::Limit)?;
    for value in char::decode_utf16(pairs.iter().copied().map(|pair| {
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    })) {
        let Ok(value) = value else {
            return Ok(None);
        };
        decoded.push(value);
    }
    Ok(Some(Cow::Owned(decoded)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FactId, GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceSpan};

    const CONFIG: &[u8] = br#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/v3/*"],"v3":["src/v3/index"]}}}"#;

    #[test]
    fn target_stars_require_a_nonempty_selected_source_star() {
        for bytes in [
            br#"{"compilerOptions":{"paths":{"v3":["src/v3/*"]}}}"#.as_slice(),
            br#"{"compilerOptions":{"paths":{"v*3":["src/v3/*"]}}}"#.as_slice(),
        ] {
            let record = file(1, "tsconfig.json", bytes);
            let files = BTreeMap::from([(record.id, &record)]);
            let mut work = ResolutionWorkBudget::new(10_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(
                &files,
                &[TypeScriptConfigInput::new(record.id, bytes)],
                &mut work,
                &cancellation,
            )
            .unwrap();
            assert!(matches!(
                configs
                    .select("src/main.ts", "v3", &mut work, &cancellation)
                    .unwrap(),
                Selection::Refused(Refusal::Unsupported)
            ));
        }
    }

    fn file(id: u8, path: &str, bytes: &[u8]) -> FileRecord {
        let id = FileId::from_bytes([id; 20]);
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let hash = content_hash(bytes);
        let length = u64::try_from(bytes.len()).unwrap();
        FileRecord {
            id,
            repository,
            generation,
            path: path.to_owned(),
            path_locator: None,
            content_hash: hash,
            byte_length: length,
            language: "json".to_owned(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: FactId::from_bytes([3; 20]),
            evidence: FactEvidence {
                source: Some(SourceRef::new(
                    repository,
                    generation,
                    SourceSpan::new(id, 0, length).unwrap(),
                    hash,
                    None,
                )),
                derivation: Vec::new(),
            },
        }
    }

    #[test]
    fn checked_mapping_retains_selected_physical_source_and_specificity() {
        let record = file(1, "tsconfig.json", CONFIG);
        let files = BTreeMap::from([(record.id, &record)]);
        let mut work = ResolutionWorkBudget::new(10_000);
        let cancellation = Cancellation::new();
        let configs = Configurations::build(
            &files,
            &[TypeScriptConfigInput::new(record.id, CONFIG)],
            &mut work,
            &cancellation,
        )
        .unwrap();
        for (module, expected_pattern, expected) in [
            ("v3", "v3", "src/v3/index"),
            ("v3/currentInstance", "v3/*", "src/v3/currentInstance"),
        ] {
            let Selection::Mapped {
                source,
                ancestors,
                pattern,
                candidates,
            } = configs
                .select("src/main.ts", module, &mut work, &cancellation)
                .unwrap()
            else {
                panic!("configured module is unavailable")
            };
            assert_eq!(source, record.evidence.source.as_ref().unwrap());
            assert!(ancestors.is_empty());
            assert_eq!(source.content_hash(), content_hash(CONFIG));
            assert_eq!(pattern, expected_pattern);
            assert_eq!(candidates, vec![expected.to_owned()]);
        }
        for module in [
            "magic-string",
            "./v3",
            "v3/",
            "v3/.",
            "v3/../..",
            "v3/../../../outside",
        ] {
            assert!(
                !matches!(
                    configs
                        .select("src/main.ts", module, &mut work, &cancellation)
                        .unwrap(),
                    Selection::Mapped { .. }
                ),
                "{module}"
            );
        }
    }

    #[test]
    fn vue_three_relative_chains_retain_root_paths_and_every_physical_config() {
        let root =
            include_bytes!("../../../rootlight-service/tests/fixtures/vue_aliases/tsconfig.json");
        for (path, bytes) in [
            ("test/tsconfig.json", include_bytes!("../../../rootlight-service/tests/fixtures/vue_aliases/test/tsconfig.json").as_slice()),
            ("packages/server-renderer/test/tsconfig.json", include_bytes!("../../../rootlight-service/tests/fixtures/vue_aliases/packages/server-renderer/test/tsconfig.json").as_slice()),
            ("packages/compiler-sfc/test/tsconfig.json", include_bytes!("../../../rootlight-service/tests/fixtures/vue_aliases/packages/compiler-sfc/test/tsconfig.json").as_slice()),
        ] {
            let root_file = file(1, "tsconfig.json", root);
            let child = file(2, path, bytes);
            let mut work = ResolutionWorkBudget::new(100_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(&BTreeMap::from([(root_file.id, &root_file), (child.id, &child)]), &[TypeScriptConfigInput::new(root_file.id, root), TypeScriptConfigInput::new(child.id, bytes)], &mut work, &cancellation).unwrap();
            let importer = format!("{}/fixture.ts", path.rsplit_once('/').unwrap().0);
            let Selection::Mapped { source, ancestors, candidates, .. } = configs.select(&importer, "shared/util", &mut work, &cancellation).unwrap() else { panic!("source-verified inheritance is unavailable") };
            assert_eq!(source, child.evidence.source.as_ref().unwrap());
            assert_eq!(ancestors, [root_file.evidence.source.clone().unwrap()]);
            assert_eq!(candidates, ["src/shared/util"]);
        }
    }

    #[test]
    fn child_options_override_independently_and_paths_replace_instead_of_merge() {
        for (parent, child, module, expected) in [
            (br#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#.as_slice(), br#"{"extends":"../base/tsconfig.json"}"#.as_slice(), "v3/item", Some("base/src/item")),
            (br#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/*"]}}}"#, br#"{"extends":"../base/tsconfig.json","compilerOptions":{"baseUrl":"./own"}}"#, "v3/item", Some("child/own/src/item")),
            (br#"{"compilerOptions":{"baseUrl":".","paths":{"v3/*":["src/*"]}}}"#, br#"{"extends":"../base/tsconfig.json","compilerOptions":{"paths":{"v3/*":["replacement/*"]}}}"#, "v3/item", Some("base/replacement/item")),
            (br#"{"compilerOptions":{"paths":{"v3/*":["src/*"]}}}"#, br#"{"extends":"../base/tsconfig.json","compilerOptions":{"paths":{"v3/*":["replacement/*"]}}}"#, "v3/item", Some("child/replacement/item")),
            (CONFIG, br#"{"extends":"../base/tsconfig.json","compilerOptions":{"paths":{}}}"#, "v3/item", None),
            (CONFIG, br#"{"extends":"../base/tsconfig.json","compilerOptions":{"paths":{"other/*":["own/*"]}}}"#, "v3/item", None),
        ] {
            let parent_file = file(1, "base/tsconfig.json", parent);
            let child_file = file(2, "child/tsconfig.json", child);
            let mut work = ResolutionWorkBudget::new(100_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(&BTreeMap::from([(parent_file.id, &parent_file), (child_file.id, &child_file)]), &[TypeScriptConfigInput::new(parent_file.id, parent), TypeScriptConfigInput::new(child_file.id, child)], &mut work, &cancellation).unwrap();
            match configs.select("child/main.ts", module, &mut work, &cancellation).unwrap() {
                Selection::Mapped { ancestors, candidates, .. } => {
                    assert_eq!(candidates, [expected.unwrap()]);
                    assert_eq!(ancestors, [parent_file.evidence.source.clone().unwrap()]);
                }
                Selection::NoMapping => assert!(expected.is_none()),
                _ => panic!("declared options must not borrow another scope"),
            }
        }
    }

    #[test]
    fn every_ancestor_must_be_available_even_when_child_overrides_all_lookup_options() {
        let child = br#"{"extends":"../base/tsconfig.json","compilerOptions":{"baseUrl":".","paths":{"v3/*":["own/*"]}}}"#;
        for parent in [
            b"{".as_slice(),
            br#"{"extends":"../child/tsconfig.json"}"#,
            br#"{"compilerOptions":{"paths":{"v3":["x"],"v3":["y"]}}}"#,
        ] {
            let parent_file = file(1, "base/tsconfig.json", parent);
            let child_file = file(2, "child/tsconfig.json", child);
            let cancellation = Cancellation::new();
            for available in [false, true] {
                let mut work = ResolutionWorkBudget::new(100_000);
                let mut inputs = vec![TypeScriptConfigInput::new(child_file.id, child)];
                if available {
                    inputs.push(TypeScriptConfigInput::new(parent_file.id, parent));
                }
                let configs = Configurations::build(
                    &BTreeMap::from([(parent_file.id, &parent_file), (child_file.id, &child_file)]),
                    &inputs,
                    &mut work,
                    &cancellation,
                )
                .unwrap();
                assert!(matches!(
                    configs
                        .select("child/main.ts", "v3/item", &mut work, &cancellation)
                        .unwrap(),
                    Selection::Refused(_)
                ));
            }
        }
        for child in [
            br#"{"extends":"missing-package"}"#.as_slice(),
            br#"{"extends":["../base/tsconfig.json"]}"#,
            br#"{"extends":null}"#,
            br#"{"extends":"../../escape/tsconfig.json"}"#,
            br#"{"extends":"..\\base\\tsconfig.json"}"#,
            br#"{"extends":"../missing/tsconfig.json"}"#,
            br#"{"extends":"../base/tsconfig.json","compilerOptions":{"paths":null}}"#,
            br#"{"extends":"../base/tsconfig.json","compilerOptions":{"baseUrl":null}}"#,
        ] {
            let parent = file(1, "base/tsconfig.json", CONFIG);
            let child_file = file(2, "child/tsconfig.json", child);
            let mut work = ResolutionWorkBudget::new(100_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(
                &BTreeMap::from([(parent.id, &parent), (child_file.id, &child_file)]),
                &[
                    TypeScriptConfigInput::new(parent.id, CONFIG),
                    TypeScriptConfigInput::new(child_file.id, child),
                ],
                &mut work,
                &cancellation,
            )
            .unwrap();
            assert!(matches!(
                configs
                    .select("child/main.ts", "v3/item", &mut work, &cancellation)
                    .unwrap(),
                Selection::Refused(_)
            ));
        }
    }

    #[test]
    fn inheritance_depth_and_cross_generation_membership_are_bounded() {
        for count in [MAX_CONFIG_DEPTH, MAX_CONFIG_DEPTH + 1] {
            let bodies: Vec<_> = (0..count)
                .map(|index| {
                    if index + 1 == count {
                        CONFIG.to_vec()
                    } else {
                        format!(r#"{{"extends":"../c{}/tsconfig.json"}}"#, index + 1).into_bytes()
                    }
                })
                .collect();
            let records: Vec<_> = bodies
                .iter()
                .enumerate()
                .map(|(index, bytes)| {
                    file(
                        u8::try_from(index + 1).unwrap(),
                        &format!("c{index}/tsconfig.json"),
                        bytes,
                    )
                })
                .collect();
            let files = records.iter().map(|file| (file.id, file)).collect();
            let inputs: Vec<_> = records
                .iter()
                .zip(&bodies)
                .map(|(file, bytes)| TypeScriptConfigInput::new(file.id, bytes))
                .collect();
            let mut work = ResolutionWorkBudget::new(1_000_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(&files, &inputs, &mut work, &cancellation).unwrap();
            let result = configs.select("c0/main.ts", "v3/item", &mut work, &cancellation);
            if count == MAX_CONFIG_DEPTH {
                let Selection::Mapped { ancestors, .. } = result.unwrap() else {
                    panic!("exact depth must fit")
                };
                assert_eq!(ancestors.len(), MAX_CONFIG_DEPTH - 1);
            } else {
                assert!(matches!(result, Err(TypeScriptConfigError::Limit)));
            }
        }
        let child_bytes = br#"{"extends":"../base/tsconfig.json"}"#;
        let child = file(2, "child/tsconfig.json", child_bytes);
        let mut parent = file(1, "base/tsconfig.json", CONFIG);
        parent.generation = GenerationId::from_bytes([9; 20]);
        let source = parent.evidence.source.clone().unwrap();
        parent.evidence.source = Some(SourceRef::new(
            parent.repository,
            parent.generation,
            source.span(),
            source.content_hash(),
            None,
        ));
        let mut work = ResolutionWorkBudget::new(100_000);
        let cancellation = Cancellation::new();
        let configs = Configurations::build(
            &BTreeMap::from([(parent.id, &parent), (child.id, &child)]),
            &[
                TypeScriptConfigInput::new(parent.id, CONFIG),
                TypeScriptConfigInput::new(child.id, child_bytes),
            ],
            &mut work,
            &cancellation,
        )
        .unwrap();
        assert!(matches!(
            configs.select("child/main.ts", "v3/item", &mut work, &cancellation),
            Err(TypeScriptConfigError::SourceIdentity)
        ));
    }

    #[test]
    fn inherited_selection_exact_work_short_and_cancellation_remain_typed() {
        let bytes = br#"{"extends":"../tsconfig.json"}"#;
        let parent = file(1, "tsconfig.json", CONFIG);
        let child = file(2, "test/tsconfig.json", bytes);
        let cancellation = Cancellation::new();
        let configs = Configurations::build(
            &BTreeMap::from([(parent.id, &parent), (child.id, &child)]),
            &[
                TypeScriptConfigInput::new(parent.id, CONFIG),
                TypeScriptConfigInput::new(child.id, bytes),
            ],
            &mut ResolutionWorkBudget::new(100_000),
            &cancellation,
        )
        .unwrap();
        let mut work = ResolutionWorkBudget::new(100_000);
        assert!(matches!(
            configs
                .select("test/main.ts", "v3/item", &mut work, &cancellation)
                .unwrap(),
            Selection::Mapped { .. }
        ));
        let floor = work.consumed();
        assert!(matches!(
            configs
                .select(
                    "test/main.ts",
                    "v3/item",
                    &mut ResolutionWorkBudget::new(floor),
                    &cancellation
                )
                .unwrap(),
            Selection::Mapped { .. }
        ));
        assert!(matches!(
            configs.select(
                "test/main.ts",
                "v3/item",
                &mut ResolutionWorkBudget::new(floor - 1),
                &cancellation
            ),
            Err(TypeScriptConfigError::Resolution(
                ResolutionError::WorkLimit { .. }
            ))
        ));
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(matches!(
            configs.select(
                "test/main.ts",
                "v3/item",
                &mut ResolutionWorkBudget::new(100_000),
                &cancellation
            ),
            Err(TypeScriptConfigError::Resolution(
                ResolutionError::Cancelled(_)
            ))
        ));
    }

    #[test]
    fn absent_missing_and_duplicate_configuration_are_distinct() {
        let record = file(1, "tsconfig.json", CONFIG);
        let files = BTreeMap::from([(record.id, &record)]);
        let cancellation = Cancellation::new();
        let mut work = ResolutionWorkBudget::new(10_000);
        let absent =
            Configurations::build(&BTreeMap::new(), &[], &mut work, &cancellation).unwrap();
        assert!(matches!(
            absent
                .select("src/main.ts", "v3", &mut work, &cancellation)
                .unwrap(),
            Selection::NoConfig
        ));
        let missing = Configurations::build(&files, &[], &mut work, &cancellation).unwrap();
        assert!(matches!(
            missing
                .select("src/main.ts", "v3", &mut work, &cancellation)
                .unwrap(),
            Selection::Refused(Refusal::MissingSource)
        ));
        let input = TypeScriptConfigInput::new(record.id, CONFIG);
        let duplicate =
            Configurations::build(&files, &[input, input], &mut work, &cancellation).unwrap();
        assert!(matches!(
            duplicate
                .select("src/main.ts", "v3", &mut work, &cancellation)
                .unwrap(),
            Selection::Refused(Refusal::Duplicate)
        ));
        assert_ne!(absent.digest(), missing.digest());
        assert_ne!(missing.digest(), duplicate.digest());
    }

    #[test]
    fn nearest_refused_config_cannot_donate_a_parent_mapping() {
        for body in [
            b"{".as_slice(),
            br#"{"extends":"unproved-package/tsconfig"}"#,
            br#"{"compilerOptions":{"paths":{"v3":["x"],"v3":["y"]}}}"#,
        ] {
            let root = file(1, "tsconfig.json", CONFIG);
            let nested = file(2, "src/tsconfig.json", body);
            let files = BTreeMap::from([(root.id, &root), (nested.id, &nested)]);
            let mut work = ResolutionWorkBudget::new(10_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(
                &files,
                &[
                    TypeScriptConfigInput::new(root.id, CONFIG),
                    TypeScriptConfigInput::new(nested.id, body),
                ],
                &mut work,
                &cancellation,
            )
            .unwrap();
            assert!(matches!(
                configs
                    .select("src/main.ts", "v3", &mut work, &cancellation)
                    .unwrap(),
                Selection::Refused(_)
            ));
            assert!(matches!(
                configs
                    .select("other/main.ts", "v3", &mut work, &cancellation)
                    .unwrap(),
                Selection::Mapped { .. }
            ));
        }
    }

    #[test]
    fn duplicate_config_paths_and_every_competitor_hash_remain_in_context() {
        let first = file(1, "tsconfig.json", CONFIG);
        let mut prior = None;
        for bytes in [
            CONFIG,
            br#"{"compilerOptions":{"paths":{"v3":["other"]}}}"#.as_slice(),
        ] {
            let second = file(2, "tsconfig.json", bytes);
            let files = BTreeMap::from([(first.id, &first), (second.id, &second)]);
            let mut work = ResolutionWorkBudget::new(10_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(
                &files,
                &[
                    TypeScriptConfigInput::new(first.id, CONFIG),
                    TypeScriptConfigInput::new(second.id, bytes),
                ],
                &mut work,
                &cancellation,
            )
            .unwrap();
            assert!(matches!(
                configs
                    .select("src/main.ts", "v3", &mut work, &cancellation)
                    .unwrap(),
                Selection::Refused(Refusal::Duplicate)
            ));
            if let Some(prior) = prior {
                assert_ne!(configs.digest(), prior);
            }
            prior = Some(configs.digest());
        }
    }

    #[test]
    fn stale_foreign_partial_and_tampered_config_sources_fail_typed() {
        for variant in 0..5 {
            let mut record = file(1, "tsconfig.json", CONFIG);
            let source = record.evidence.source.clone().unwrap();
            record.evidence.source = Some(match variant {
                0 => SourceRef::new(
                    RepositoryId::from_bytes([8; 16]),
                    source.generation(),
                    source.span(),
                    source.content_hash(),
                    None,
                ),
                1 => SourceRef::new(
                    source.repository(),
                    GenerationId::from_bytes([8; 20]),
                    source.span(),
                    source.content_hash(),
                    None,
                ),
                2 => SourceRef::new(
                    source.repository(),
                    source.generation(),
                    SourceSpan::new(record.id, 1, record.byte_length).unwrap(),
                    source.content_hash(),
                    None,
                ),
                3 => SourceRef::new(
                    source.repository(),
                    source.generation(),
                    source.span(),
                    content_hash(b"stale"),
                    None,
                ),
                _ => source,
            });
            let files = BTreeMap::from([(record.id, &record)]);
            let bytes = if variant == 4 {
                b"tampered".as_slice()
            } else {
                CONFIG
            };
            assert!(matches!(
                Configurations::build(
                    &files,
                    &[TypeScriptConfigInput::new(record.id, bytes)],
                    &mut ResolutionWorkBudget::new(10_000),
                    &Cancellation::new()
                ),
                Err(TypeScriptConfigError::SourceIdentity)
            ));
        }
    }

    #[test]
    fn utf16_config_mapping_retains_raw_hash_and_full_physical_source() {
        for little in [false, true] {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in std::str::from_utf8(CONFIG).unwrap().encode_utf16() {
                bytes.extend_from_slice(&if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            let record = file(1, "tsconfig.json", &bytes);
            let files = BTreeMap::from([(record.id, &record)]);
            let mut work = ResolutionWorkBudget::new(10_000);
            let cancellation = Cancellation::new();
            let configs = Configurations::build(
                &files,
                &[TypeScriptConfigInput::new(record.id, &bytes)],
                &mut work,
                &cancellation,
            )
            .unwrap();
            let Selection::Mapped { source, .. } = configs
                .select("src/main.ts", "v3", &mut work, &cancellation)
                .unwrap()
            else {
                panic!("UTF16 mapping unavailable")
            };
            assert_eq!(source.content_hash(), content_hash(&bytes));
            assert_eq!(
                source.span().end_byte(),
                u64::try_from(bytes.len()).unwrap()
            );
            assert_ne!(source.content_hash(), content_hash(CONFIG));
        }
    }

    #[test]
    fn context_limits_and_cancellation_never_become_source_certainty() {
        let record = file(1, "tsconfig.json", CONFIG);
        let files = BTreeMap::from([(record.id, &record)]);
        let cancellation = Cancellation::new();
        assert!(cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest));
        assert!(matches!(
            Configurations::build(
                &files,
                &[TypeScriptConfigInput::new(record.id, CONFIG)],
                &mut ResolutionWorkBudget::new(10_000),
                &cancellation
            ),
            Err(TypeScriptConfigError::Resolution(
                ResolutionError::Cancelled(_)
            ))
        ));
        assert!(matches!(
            Configurations::build(
                &files,
                &[TypeScriptConfigInput::new(record.id, CONFIG)],
                &mut ResolutionWorkBudget::new(1),
                &Cancellation::new()
            ),
            Err(TypeScriptConfigError::Resolution(
                ResolutionError::WorkLimit { .. }
            ))
        ));
        let paths = (0..=MAX_PATHS)
            .map(|index| (format!("alias{index}/*"), serde_json::json!(["src/*"])))
            .collect::<serde_json::Map<_, _>>();
        let bytes =
            serde_json::to_vec(&serde_json::json!({"compilerOptions":{"paths":paths}})).unwrap();
        let many = file(2, "tsconfig.json", &bytes);
        assert!(matches!(
            Configurations::build(
                &BTreeMap::from([(many.id, &many)]),
                &[TypeScriptConfigInput::new(many.id, &bytes)],
                &mut ResolutionWorkBudget::new(100_000),
                &Cancellation::new()
            ),
            Err(TypeScriptConfigError::Limit)
        ));
        let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert!(matches!(
            input_bytes(&[TypeScriptConfigInput::new(record.id, &oversized)]),
            Err(TypeScriptConfigError::Limit)
        ));
    }
}
