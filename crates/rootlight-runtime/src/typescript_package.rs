//! Verifies the fixed TypeScript compiler payload in a versioned Windows package.

use std::{
    ffi::OsStr,
    fs::{self, Metadata},
    io::Read as _,
    path::{Component, Path, PathBuf},
};

use rootlight_build::version::Version;
use rootlight_crypto::Sha256;
use serde::Deserialize;

/// The native target with an isolated TypeScript interpreter backend.
pub const TARGET: &str = "x86_64-pc-windows-msvc";
/// Prefix reserved for installed TypeScript compiler payloads.
pub const NAMESPACE: &str = "share/rootlight/typescript/";
/// The compiler payload's version-relative install location.
pub const DESTINATION: &str = "share/rootlight/typescript/4.9.5";
/// The archive manifest role for files in the compiler payload.
pub const ARCHIVE_KIND: &str = "typescript_compiler";

const MANIFEST_NAME: &str = "compiler-manifest.json";
const MANIFEST: &[u8] = include_bytes!("typescript_package/manifest.json");

/// The package role carried by one authenticated member.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The compiler entry point loaded by Rootlight's fixed driver.
    Compiler,
    /// One standard library declaration.
    Declaration,
    /// License or third-party notice shipped with the compiler.
    Notice,
    /// The exact source-derived manifest.
    Manifest,
}

/// A pinned path, length and digest in the source-derived package projection.
#[derive(Debug, Deserialize)]
pub struct Entry {
    /// Slash-separated path below [`DESTINATION`].
    pub path: String,
    /// Fixed purpose in the package projection.
    pub role: Role,
    /// Exact file length.
    pub bytes: u64,
    /// Lowercase SHA-256 over the file's physical bytes.
    pub sha256: String,
}

/// One verified file from the staged or versioned compiler payload.
pub struct VerifiedFile {
    /// Expected package manifest entry.
    pub entry: Entry,
    /// Absolute path from which the bytes were read.
    pub source: PathBuf,
    /// Exact bytes read from the file.
    pub bytes: Vec<u8>,
}

/// Errors discovering or authenticating the compiler payload.
#[derive(Debug, thiserror::Error)]
pub enum PayloadError {
    /// The path is outside a supported layout or contains a linked component.
    #[error("invalid typescript compiler package path")]
    Path,
    /// The expected payload cannot be read from disk.
    #[error("typescript compiler package input is unavailable")]
    Read,
    /// The exact compiler inventory or a physical file differs from its pin.
    #[error("typescript compiler package inventory or digest mismatch")]
    Integrity,
}

#[derive(Deserialize)]
struct Manifest {
    entries: Vec<Entry>,
}

/// Returns the complete compiler package inventory, including the manifest.
///
/// # Panics
/// Panics if the source-derived manifest embedded at build time is malformed.
#[must_use]
pub fn entries() -> Vec<Entry> {
    let Manifest { mut entries } =
        serde_json::from_slice(MANIFEST).expect("checked-in compiler manifest");
    entries.push(Entry {
        path: MANIFEST_NAME.to_owned(),
        role: Role::Manifest,
        bytes: MANIFEST.len() as u64,
        sha256: sha256(MANIFEST),
    });
    entries
}

/// Verifies an already staged compiler payload against its complete source pin.
///
/// # Errors
/// Rejects linked paths, inaccessible entries, extra files, missing members,
/// and any changed bytes before returning the complete inventory.
pub fn verify(directory: &Path) -> Result<Vec<VerifiedFile>, PayloadError> {
    if directory
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(PayloadError::Path);
    }
    let root = std::path::absolute(directory).map_err(|_| PayloadError::Path)?;
    check_path(&root, true)?;
    check_inventory(
        &root,
        &[
            "LICENSE.txt",
            "ThirdPartyNoticeText.txt",
            MANIFEST_NAME,
            "compiler",
        ],
    )?;
    let compiler = root.join("compiler");
    check_inventory(&compiler, &["lib"])?;
    let entries = entries();
    let libraries: Vec<_> = entries
        .iter()
        .filter_map(|row| row.path.strip_prefix("compiler/lib/"))
        .collect();
    check_inventory(&compiler.join("lib"), &libraries)?;
    entries
        .into_iter()
        .map(|entry| read_member(&root, entry))
        .collect()
}

/// Resolves the compiler pinned alongside the invoking versioned daemon.
///
/// # Errors
/// Rejects unpackaged executable paths, linked ancestors, and unauthenticated
/// payloads. The result grants no permission to run an interpreter.
pub fn discover(executable: &Path) -> Result<Vec<VerifiedFile>, PayloadError> {
    let bin = executable.parent().ok_or(PayloadError::Path)?;
    let version = bin.parent().ok_or(PayloadError::Path)?;
    let versions = version.parent().ok_or(PayloadError::Path)?;
    let name = version
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(PayloadError::Path)?;
    if executable.file_name() != Some(OsStr::new("rootlight-daemon.exe"))
        || bin.file_name() != Some(OsStr::new("bin"))
        || versions.file_name() != Some(OsStr::new("versions"))
        || !Version::parse(name).is_ok_and(|part| part.to_string() == name)
    {
        return Err(PayloadError::Path);
    }
    check_path(executable, false)?;
    verify(&version.join(DESTINATION))
}

fn check_inventory(directory: &Path, names: &[&str]) -> Result<(), PayloadError> {
    check_path(directory, true)?;
    let observed = fs::read_dir(directory).map_err(|_| PayloadError::Read)?;
    let mut count = 0;
    for entry in observed {
        let name = entry.map_err(|_| PayloadError::Read)?.file_name();
        if !names.iter().any(|expected| name == OsStr::new(expected)) {
            return Err(PayloadError::Integrity);
        }
        count += 1;
    }
    if count != names.len() {
        return Err(PayloadError::Integrity);
    }
    Ok(())
}

fn read_member(root: &Path, entry: Entry) -> Result<VerifiedFile, PayloadError> {
    let source = root.join(&entry.path);
    let before = check_path(&source, false)?;
    if before.len() != entry.bytes {
        return Err(PayloadError::Integrity);
    }
    let file = super::open_discovery_no_follow(&source).map_err(|_| PayloadError::Read)?;
    let opened = file.metadata().map_err(|_| PayloadError::Read)?;
    if !is_regular(&opened, false) || opened.len() != entry.bytes {
        return Err(PayloadError::Integrity);
    }
    let mut bytes = Vec::new();
    file.take(entry.bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PayloadError::Read)?;
    if bytes.len() as u64 != entry.bytes || sha256(&bytes) != entry.sha256 {
        return Err(PayloadError::Integrity);
    }
    Ok(VerifiedFile {
        entry,
        source,
        bytes,
    })
}

fn check_path(path: &Path, directory: bool) -> Result<Metadata, PayloadError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(PayloadError::Path);
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(PayloadError::Path);
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| PayloadError::Read)?;
        if !is_regular(&metadata, true) {
            return Err(PayloadError::Path);
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| PayloadError::Read)?;
    if !is_regular(&metadata, directory) {
        return Err(PayloadError::Path);
    }
    Ok(metadata)
}

fn is_regular(metadata: &Metadata, directory: bool) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return false;
        }
    }
    !metadata.is_symlink()
        && if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        }
}

fn sha256(bytes: &[u8]) -> String {
    rootlight_encoding::HEXLOWER.encode(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_manifest_is_the_reviewed_distribution_projection() {
        let entries = entries();
        assert_eq!(entries.len(), 77);
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.role == Role::Declaration)
                .count(),
            73
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.role == Role::Compiler)
                .count(),
            1
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.role == Role::Notice)
                .count(),
            2
        );
        assert_eq!(
            sha256(MANIFEST),
            "a8a186d2e45b02e5ecc814f98d518a1616d9a2dc7d9a64e76f7a9051748f4845"
        );
    }

    #[test]
    fn compiler_discovery_requires_a_concrete_versioned_daemon() {
        for path in [
            "rootlight-daemon.exe",
            "current/bin/rootlight-daemon.exe",
            "versions/not-a-version/bin/rootlight-daemon.exe",
            "versions/1.2.3/bin/rootlight.exe",
        ] {
            assert!(
                matches!(discover(Path::new(path)), Err(PayloadError::Path)),
                "{path}"
            );
        }
        assert!(matches!(
            verify(Path::new("not-a-root/../compiler")),
            Err(PayloadError::Path)
        ));
    }
}
