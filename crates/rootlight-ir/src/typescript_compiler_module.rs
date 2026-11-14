//! Bounded, source-owned compiler observations for one native module import.
//!
//! Canonical envelopes bind packet parents and lookup witnesses. Their integrity
//! does not authenticate a compiler or establish selected-program completeness.

use std::{
    collections::BTreeSet,
    io::{self, Write},
};

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef, FileRecord, SourceRef,
    SourceSpan,
};

/// Namespace of a compiler projection for one exact native import statement.
pub const TYPESCRIPT_COMPILER_MODULE_NAMESPACE: &str = "rootlight.typescript_compiler_module";
/// Maximum encoded compiler-import projection payload.
pub const MAX_TYPESCRIPT_COMPILER_MODULE_BYTES: usize = 1024 * 1024;
const MAX_PROFILES: usize = 16;
const MAX_PROFILE_LOOKUPS: usize = 512;
const MAX_LOOKUPS: usize = 4096;
const MAX_CONFIG_SOURCES: usize = 128;
const MAX_PARENTS: usize = 512;
const MAX_TEXT: usize = 4096;

/// Exact compiler-selected module and its explicit program lookup evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerModule {
    /// Physical quoted literal range inside the envelope's import statement.
    pub literal: SourceSpan,
    /// Decoded module spelling, independently checked against native evidence.
    pub module: String,
    /// Whole-file physical source selected by every admitted profile.
    pub target: SourceRef,
    /// Current generation-neutral inventory of all indexed files.
    pub inventory: ContentHash,
    /// Configured provider and program-capture context.
    pub context: ContentHash,
    /// Complete authenticated compiler/interpreter/driver bundle identity.
    pub bundle: ContentHash,
    /// Explicit selected programs, with actual ordered lookup observations.
    pub profiles: Vec<TypeScriptCompilerModuleProfile>,
}

/// One explicit selected program's relevant configuration and import trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerModuleProfile {
    /// Opaque selected-program label, not an inferred nearest configuration.
    pub id: String,
    /// Complete physical configuration sources consumed by this profile.
    pub configuration_sources: Vec<SourceRef>,
    /// Canonical effective-options identity supplied by the projector.
    pub effective_options: ContentHash,
    /// Configuration and per-import lookups in their actual recorded order.
    pub lookups: Vec<TypeScriptCompilerModuleLookup>,
}

/// An admitted lookup result; unavailable context has no representable variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptCompilerModuleLookupOutcome {
    /// A file or directory exists within the captured inventory.
    Present,
    /// The admitted inventory establishes the requested path's absence.
    KnownAbsent,
}

/// Actual compiler-host observation, with a current positive file witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCompilerModuleLookup {
    /// Canonical path under the virtual project or compiler-library root.
    pub path: String,
    /// One supported compiler-host operation, encoded in snake_case.
    pub operation: String,
    /// Presence or known absence within the admitted inventory.
    pub outcome: TypeScriptCompilerModuleLookupOutcome,
    /// Whole current project file for a positive file lookup; absent for directories.
    pub source: Option<SourceRef>,
    /// Compiler-library content identity, or a corroborating project-file hash.
    pub content_hash: Option<ContentHash>,
}

/// Malformed, noncanonical, foreign or over-budget compiler-module evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript compiler module evidence")]
pub struct TypeScriptCompilerModuleError;

/// Encodes one compiler projection owned by a complete native import statement.
///
/// Profiles/configuration references and derivation parents are canonicalized;
/// ordered lookup traces are preserved. The caller must separately authenticate
/// compiler provenance, all packet parents, current files and profile completeness.
///
/// # Errors
/// Rejects invalid ownership, witnesses, bounds, duplicate profiles or allocation.
pub fn new_typescript_compiler_module_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    source: SourceRef,
    proof: &TypeScriptCompilerModule,
    parents: &[FactRef],
) -> Result<ExtensionEnvelope, TypeScriptCompilerModuleError> {
    let span = source.span();
    if !owned(&source, repository, generation)
        || span.start_byte() == span.end_byte()
        || proof.literal.file() != span.file()
        || proof.literal.start_byte() == proof.literal.end_byte()
        || proof.literal.start_byte() < span.start_byte()
        || proof.literal.end_byte() > span.end_byte()
        || proof.module.is_empty()
        || proof.module.len() > MAX_TEXT
        || proof.module.chars().any(char::is_control)
        || proof.profiles.is_empty()
        || proof.profiles.len() > MAX_PROFILES
        || parents.is_empty()
        || parents.len() > MAX_PARENTS
        || !parents.contains(&FactRef::Fact(provenance))
        || !whole(&proof.target, repository, generation)
    {
        return Err(TypeScriptCompilerModuleError);
    }
    let mut lookups = 0_usize;
    for profile in &proof.profiles {
        if profile.id.is_empty()
            || profile.id.len() > 256
            || !profile
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || profile.configuration_sources.is_empty()
            || profile.configuration_sources.len() > MAX_CONFIG_SOURCES
            || profile.lookups.is_empty()
            || profile.lookups.len() > MAX_PROFILE_LOOKUPS
            || profile
                .configuration_sources
                .iter()
                .any(|s| !whole(s, repository, generation))
        {
            return Err(TypeScriptCompilerModuleError);
        }
        lookups = lookups
            .checked_add(profile.lookups.len())
            .filter(|n| *n <= MAX_LOOKUPS)
            .ok_or(TypeScriptCompilerModuleError)?;
        for lookup in &profile.lookups {
            validate_lookup(lookup, repository, generation)?;
        }
        if !profile.lookups.iter().any(|lookup| {
            lookup.outcome == TypeScriptCompilerModuleLookupOutcome::Present
                && lookup.source.as_ref() == Some(&proof.target)
                && matches!(
                    lookup.operation.as_str(),
                    "read_file" | "file_exists" | "realpath"
                )
        }) {
            return Err(TypeScriptCompilerModuleError);
        }
    }
    let mut proof = proof.clone();
    proof
        .profiles
        .sort_unstable_by(|left, right| left.id.cmp(&right.id));
    if proof
        .profiles
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(TypeScriptCompilerModuleError);
    }
    for profile in &mut proof.profiles {
        profile.configuration_sources.sort_unstable();
        profile.configuration_sources.dedup();
    }
    let mut derivation = parents.to_vec();
    derivation.sort_unstable();
    derivation.dedup();
    let payload = String::from_utf8(encoded(&proof, MAX_TYPESCRIPT_COMPILER_MODULE_BYTES)?)
        .map_err(|_| TypeScriptCompilerModuleError)?;
    let identity = encoded(
        &(
            TYPESCRIPT_COMPILER_MODULE_NAMESPACE,
            "1",
            repository,
            generation,
            provenance,
            &source,
            &payload,
            &derivation,
        ),
        2 * MAX_TYPESCRIPT_COMPILER_MODULE_BYTES,
    )?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_compiler_module/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_COMPILER_MODULE_NAMESPACE.to_owned(),
        version: "1".to_owned(),
        criticality: ExtensionCriticality::Noncritical,
        payload,
        provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation,
        },
    })
}

/// Decodes and rebuilds the complete canonical projection identity.
///
/// # Errors
/// Rejects unknown fields, payload bounds, unsupported shape or any envelope mutation.
pub fn decode_typescript_compiler_module_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptCompilerModule, TypeScriptCompilerModuleError> {
    if envelope.namespace != TYPESCRIPT_COMPILER_MODULE_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_COMPILER_MODULE_BYTES
    {
        return Err(TypeScriptCompilerModuleError);
    }
    let proof =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptCompilerModuleError)?;
    let expected = new_typescript_compiler_module_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope
            .evidence
            .source
            .clone()
            .ok_or(TypeScriptCompilerModuleError)?,
        &proof,
        &envelope.evidence.derivation,
    )?;
    if expected != *envelope {
        return Err(TypeScriptCompilerModuleError);
    }
    Ok(proof)
}

/// Hashes the current all-file inventory without generation or provenance IDs.
///
/// Records are sorted by file ID; path, content hash, byte length and encoding
/// remain identity inputs. The checkpoint runs during admission and hashing and
/// around the bounded sort. This helper establishes no source completeness itself.
///
/// # Errors
/// Deduplicates equal inventory rows; rejects conflicting identities/paths,
/// malformed fields, allocation or a false checkpoint.
pub fn typescript_compiler_module_inventory(
    files: &[FileRecord],
    mut checkpoint: impl FnMut() -> bool,
) -> Result<ContentHash, TypeScriptCompilerModuleError> {
    if !checkpoint() || files.len() > crate::IrLimits::default().max_files {
        return Err(TypeScriptCompilerModuleError);
    }
    let mut ordered = Vec::new();
    ordered
        .try_reserve_exact(files.len())
        .map_err(|_| TypeScriptCompilerModuleError)?;
    for file in files {
        if !checkpoint()
            || file.path.is_empty()
            || file.path.len() > MAX_TEXT
            || file.encoding.is_empty()
            || file.encoding.len() > 128
        {
            return Err(TypeScriptCompilerModuleError);
        }
        ordered.push(file);
    }
    ordered.sort_unstable_by_key(|file| file.id);
    if !checkpoint() {
        return Err(TypeScriptCompilerModuleError);
    }
    let mut paths = BTreeSet::new();
    let mut previous: Option<&FileRecord> = None;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rootlight-typescript-compiler-module-inventory/1\0");
    for file in ordered {
        if !checkpoint() {
            return Err(TypeScriptCompilerModuleError);
        }
        if let Some(prior) = previous.filter(|prior| prior.id == file.id) {
            if prior.path != file.path
                || prior.content_hash != file.content_hash
                || prior.byte_length != file.byte_length
                || prior.encoding != file.encoding
            {
                return Err(TypeScriptCompilerModuleError);
            }
            continue;
        }
        if !paths.insert(file.path.as_str()) {
            return Err(TypeScriptCompilerModuleError);
        }
        previous = Some(file);
        hasher.update(file.id.as_bytes());
        hasher.update(
            &u64::try_from(file.path.len())
                .map_err(|_| TypeScriptCompilerModuleError)?
                .to_be_bytes(),
        );
        hasher.update(file.path.as_bytes());
        hasher.update(file.content_hash.as_bytes());
        hasher.update(&file.byte_length.to_be_bytes());
        hasher.update(
            &u64::try_from(file.encoding.len())
                .map_err(|_| TypeScriptCompilerModuleError)?
                .to_be_bytes(),
        );
        hasher.update(file.encoding.as_bytes());
    }
    if !checkpoint() {
        return Err(TypeScriptCompilerModuleError);
    }
    Ok(ContentHash::from_bytes(*hasher.finalize().as_bytes()))
}

fn owned(source: &SourceRef, repository: RepositoryId, generation: GenerationId) -> bool {
    source.repository() == repository && source.generation() == generation
}

fn whole(source: &SourceRef, repository: RepositoryId, generation: GenerationId) -> bool {
    owned(source, repository, generation) && source.span().start_byte() == 0
}

fn validate_lookup(
    lookup: &TypeScriptCompilerModuleLookup,
    repository: RepositoryId,
    generation: GenerationId,
) -> Result<(), TypeScriptCompilerModuleError> {
    let project = virtual_path(&lookup.path, "/__rootlight_project__");
    let tool = virtual_path(&lookup.path, "/__rootlight_tool__");
    if (!project && !tool)
        || !matches!(
            lookup.operation.as_str(),
            "read_file"
                | "file_exists"
                | "directory_exists"
                | "get_directories"
                | "read_directory"
                | "realpath"
        )
    {
        return Err(TypeScriptCompilerModuleError);
    }
    match lookup.outcome {
        TypeScriptCompilerModuleLookupOutcome::KnownAbsent
            if lookup.source.is_none() && lookup.content_hash.is_none() =>
        {
            Ok(())
        }
        TypeScriptCompilerModuleLookupOutcome::Present => {
            if let Some(source) = &lookup.source {
                if !project
                    || !whole(source, repository, generation)
                    || lookup
                        .content_hash
                        .is_some_and(|hash| hash != source.content_hash())
                    || !matches!(
                        lookup.operation.as_str(),
                        "read_file" | "file_exists" | "realpath"
                    )
                {
                    return Err(TypeScriptCompilerModuleError);
                }
                return Ok(());
            }
            let directory = matches!(
                lookup.operation.as_str(),
                "directory_exists" | "get_directories" | "read_directory" | "realpath"
            );
            if (directory && lookup.content_hash.is_none())
                || (tool
                    && lookup.content_hash.is_some()
                    && matches!(
                        lookup.operation.as_str(),
                        "read_file" | "file_exists" | "realpath"
                    ))
            {
                Ok(())
            } else {
                Err(TypeScriptCompilerModuleError)
            }
        }
        _ => Err(TypeScriptCompilerModuleError),
    }
}

fn virtual_path(path: &str, root: &str) -> bool {
    if path.len() > MAX_TEXT || path.contains(['\\', ':']) || path.chars().any(char::is_control) {
        return false;
    }
    path == root
        || path
            .strip_prefix(root)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|tail| {
                tail.split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
            })
}

fn encoded(
    value: &impl Serialize,
    maximum: usize,
) -> Result<Vec<u8>, TypeScriptCompilerModuleError> {
    struct Bounded {
        bytes: Vec<u8>,
        maximum: usize,
    }
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self
                .bytes
                .len()
                .checked_add(bytes.len())
                .is_none_or(|n| n > self.maximum)
            {
                return Err(io::Error::other("compiler module encoding limit"));
            }
            self.bytes
                .try_reserve(bytes.len())
                .map_err(|_| io::Error::other("compiler module encoding allocation"))?;
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded {
        bytes: Vec::new(),
        maximum,
    };
    serde_json::to_writer(&mut output, value).map_err(|_| TypeScriptCompilerModuleError)?;
    Ok(output.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash};

    fn source(file: u8) -> SourceRef {
        SourceRef::new(
            RepositoryId::from_bytes([1; 16]),
            GenerationId::from_bytes([2; 20]),
            SourceSpan::new(FileId::from_bytes([file; 20]), 0, 20).unwrap(),
            content_hash(&[file]),
            None,
        )
    }

    fn proof() -> TypeScriptCompilerModule {
        TypeScriptCompilerModule {
            literal: SourceSpan::new(source(3).span().file(), 8, 15).unwrap(),
            module: "./dep".to_owned(),
            target: source(4),
            inventory: content_hash(b"inventory"),
            context: content_hash(b"context"),
            bundle: content_hash(b"bundle"),
            profiles: vec![TypeScriptCompilerModuleProfile {
                id: "check".to_owned(),
                configuration_sources: vec![source(5)],
                effective_options: content_hash(b"options"),
                lookups: vec![
                    TypeScriptCompilerModuleLookup {
                        path: "/__rootlight_project__/dep.ts".to_owned(),
                        operation: "file_exists".to_owned(),
                        outcome: TypeScriptCompilerModuleLookupOutcome::Present,
                        source: Some(source(4)),
                        content_hash: Some(source(4).content_hash()),
                    },
                    TypeScriptCompilerModuleLookup {
                        path: "/__rootlight_project__".to_owned(),
                        operation: "directory_exists".to_owned(),
                        outcome: TypeScriptCompilerModuleLookupOutcome::Present,
                        source: None,
                        content_hash: None,
                    },
                    TypeScriptCompilerModuleLookup {
                        path: "/__rootlight_project__/absent.ts".to_owned(),
                        operation: "read_file".to_owned(),
                        outcome: TypeScriptCompilerModuleLookupOutcome::KnownAbsent,
                        source: None,
                        content_hash: None,
                    },
                ],
            }],
        }
    }

    fn envelope(
        proof: &TypeScriptCompilerModule,
    ) -> Result<ExtensionEnvelope, TypeScriptCompilerModuleError> {
        let provenance = FactId::from_bytes([6; 20]);
        new_typescript_compiler_module_envelope(
            source(3).repository(),
            source(3).generation(),
            provenance,
            source(3),
            proof,
            &[
                FactRef::Fact(FactId::from_bytes([8; 20])),
                FactRef::Fact(provenance),
                FactRef::Fact(FactId::from_bytes([7; 20])),
            ],
        )
    }

    #[test]
    fn compiler_module_canonical_identity_binds_source_payload_and_all_parents() {
        let original = envelope(&proof()).unwrap();
        assert_eq!(
            decode_typescript_compiler_module_envelope(&original).unwrap(),
            proof()
        );
        for mutate in [
            |e: &mut ExtensionEnvelope| e.payload.push(' '),
            |e: &mut ExtensionEnvelope| e.version = "2".to_owned(),
            |e: &mut ExtensionEnvelope| e.id = FactId::from_bytes([99; 20]),
            |e: &mut ExtensionEnvelope| e.evidence.derivation.pop().map(|_| ()).unwrap(),
            |e: &mut ExtensionEnvelope| e.evidence.derivation.reverse(),
            |e: &mut ExtensionEnvelope| e.criticality = ExtensionCriticality::Critical,
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_compiler_module_envelope(&changed).is_err());
        }
        let mut with_unknown = original;
        with_unknown.payload = with_unknown.payload.replace("known_absent", "not_admitted");
        assert!(decode_typescript_compiler_module_envelope(&with_unknown).is_err());
    }

    #[test]
    fn compiler_module_refuses_foreign_unwitnessed_and_over_budget_claims() {
        for mutate in [
            |p: &mut TypeScriptCompilerModule| {
                p.literal = SourceSpan::new(source(3).span().file(), 8, 21).unwrap()
            },
            |p: &mut TypeScriptCompilerModule| {
                p.target = SourceRef::new(
                    source(4).repository(),
                    GenerationId::from_bytes([99; 20]),
                    source(4).span(),
                    source(4).content_hash(),
                    None,
                )
            },
            |p: &mut TypeScriptCompilerModule| p.profiles[0].lookups[0].source = None,
            |p: &mut TypeScriptCompilerModule| {
                p.profiles[0].lookups[0].content_hash = Some(content_hash(b"wrong"))
            },
            |p: &mut TypeScriptCompilerModule| {
                p.profiles[0].lookups[1].path = "/__rootlight_project__/../escape".to_owned()
            },
            |p: &mut TypeScriptCompilerModule| p.profiles[0].lookups[2].source = Some(source(4)),
            |p: &mut TypeScriptCompilerModule| p.profiles[0].configuration_sources.clear(),
            |p: &mut TypeScriptCompilerModule| p.profiles.push(p.profiles[0].clone()),
        ] {
            let mut changed = proof();
            mutate(&mut changed);
            assert!(envelope(&changed).is_err());
        }
        let mut oversized = proof();
        let mut lookup = oversized.profiles[0].lookups[2].clone();
        lookup.path = format!("/__rootlight_project__/{}", "x".repeat(3900));
        oversized.profiles[0]
            .lookups
            .extend(std::iter::repeat_n(lookup, 500));
        assert!(
            envelope(&oversized).is_err(),
            "bounded serializer refuses a payload larger than one MiB"
        );
    }

    fn file(id: u8, path: &str) -> FileRecord {
        FileRecord {
            id: source(id).span().file(),
            repository: source(id).repository(),
            generation: source(id).generation(),
            path: path.to_owned(),
            path_locator: None,
            content_hash: source(id).content_hash(),
            byte_length: 20,
            language: "typescript".to_owned(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: FactId::from_bytes([6; 20]),
            evidence: FactEvidence {
                source: Some(source(id)),
                derivation: Vec::new(),
            },
        }
    }

    #[test]
    fn compiler_module_inventory_is_order_generation_and_equal_duplicate_independent() {
        let files = vec![file(3, "a.ts"), file(4, "b.ts")];
        let original = typescript_compiler_module_inventory(&files, || true).unwrap();
        let mut reordered = vec![files[1].clone(), files[0].clone(), files[0].clone()];
        for file in &mut reordered {
            file.generation = GenerationId::from_bytes([99; 20]);
        }
        assert_eq!(
            original,
            typescript_compiler_module_inventory(&reordered, || true).unwrap()
        );
        reordered[2].encoding = "utf-16le".to_owned();
        assert!(typescript_compiler_module_inventory(&reordered, || true).is_err());
        let mut changed = files.clone();
        changed[0].encoding = "utf-16le".to_owned();
        assert_ne!(
            original,
            typescript_compiler_module_inventory(&changed, || true).unwrap()
        );
        changed[1].path = "a.ts".to_owned();
        assert!(typescript_compiler_module_inventory(&changed, || true).is_err());
        let mut checkpoints = 0;
        assert!(
            typescript_compiler_module_inventory(&files, || {
                checkpoints += 1;
                checkpoints < 4
            })
            .is_err()
        );
    }
}
