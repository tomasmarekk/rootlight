//! Deterministic platform-package construction and ownership verification.
//!
//! Package state is relative, allow-listed, and removable without touching
//! user data or unowned platform resources.

#![forbid(unsafe_code)]

mod installed;

use std::collections::{BTreeMap, BTreeSet};
use std::{
    fs::{self, File},
    io::{Cursor, Read as _, Write as _},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ed25519_compact::{KeyPair, Seed};
use rootlight_build::version::Version;
use rootlight_client::{
    ArtifactMetadata, CandidateHealthCheck, CandidateHealthDiagnostic, CandidateHealthError,
    FilesystemUpdateError, FilesystemUpdateOutcome, PackageUninstallOutcome,
    ProcessCandidateHealthCheck, ReproducibilityLevel, TrustedUpdatePolicy, UPDATE_CATALOG_SCHEMA,
    UPDATE_METADATA_SCHEMA_VERSION, UPDATE_PROTOCOL_MAJOR, UPDATE_PROTOCOL_MINOR,
    UpdateCompatibility, UpdateInputPaths, UpdateMetadata, UpdatePublicKey, UpdateRuntimeStatus,
    apply_update_package_with_policy, canonical_artifact_signature_message,
    canonical_update_metadata_bytes, install_package_with_policy, recover_update,
    uninstall_package, update_runtime_status,
};
use rootlight_crypto::Sha256;
use rootlight_runtime::typescript_package;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zip::{CompressionMethod, System, ZipArchive, ZipWriter, write::SimpleFileOptions};

const SPEC_PATH: &str = "packaging/package.toml";
const SPEC_SCHEMA: &str = "rootlight.package-spec/2";
const ARCHIVE_SCHEMA: &str = "rootlight.package-manifest/3";
const LIFECYCLE_SCHEMA: &str = "rootlight.package-lifecycle/5";
const MAX_SPEC_BYTES: u64 = 256 * 1024;
const MAX_TEMPLATE_BYTES: u64 = 1024 * 1024;
const MAX_LICENSE_BYTES: u64 = 1024 * 1024;
const MAX_NOTICE_BYTES: u64 = 1024 * 1024;
const MAX_THIRD_PARTY_LICENSE_BYTES: u64 = 1024 * 1024;
const MAX_CHECKSUM_BYTES: u64 = 512;
const MAX_ARCHIVE_BYTES: u64 = 3 * 1024 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const EXPECTED_LAUNCHER: &str = "rootlight-launcher";
const EXPECTED_MCP_LAUNCHER: &str = "rootlight-mcp-launcher";
const EXPECTED_BINARIES: [&str; 6] = [
    "rootlight",
    "rootlight-adapter-host",
    "rootlight-daemon",
    "rootlight-mcp",
    "rootlight-semantic-host",
    "rootlight-web",
];
const EXPECTED_TARGETS: [&str; 5] = [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
];
const DISTRIBUTION_LICENSES: [&str; 84] = [
    "tree-sitter-hack-0.0.4-LICENSE",
    "tree-sitter-hack-0.0.4-LICENSE.TREE-SITTER",
    "tree-sitter-actionscript-0.1.0-LICENSE",
    "tree-sitter-actionscript-0.1.0-LICENSE.RILERAN",
    "tree-sitter-actionscript-0.1.0-LICENSE.JAVASCRIPT",
    "tree-sitter-actionscript-0.1.0-LICENSE.TREE-SITTER",
    "tree-sitter-ron-0.2.0-LICENSE-MIT",
    "tree-sitter-ron-0.2.0-LICENSE-APACHE",
    "tree-sitter-wesl-0.1.0-COPYRIGHT",
    "tree-sitter-wesl-0.1.0-LICENSE-MIT",
    "tree-sitter-wesl-0.1.0-LICENSE-APACHE",
    "tree-sitter-wesl-0.1.0-LICENSE-W3C.md",
    "tree-sitter-cuda-0.21.2-LICENSE",
    "tree-sitter-cuda-0.21.2-Cpp-generation-LICENSE",
    "tree-sitter-cuda-0.21.2-Cpp-gitlink-LICENSE",
    "tree-sitter-cuda-0.21.2-C-generation-LICENSE",
    "tree-sitter-coffeescript-1.0.0-LICENSE",
    "tree-sitter-meson-1.0.0-LICENSE",
    "tree-sitter-dockerfile-0.2.0-LICENSE",
    "tree-sitter-gdscript-6.1.0-LICENSE",
    "tree-sitter-hare-1.0.0-LICENSE",
    "tree-sitter-ring-1.1.1-LICENSE",
    "flux-source-parser-0.1.0-LICENSE",
    "tree-sitter-modelica-0.0.1-LICENSE",
    "tree-sitter-d-0.8.2-LICENSE.txt",
    "tree-sitter-ada-0.9.1-LICENSE.txt",
    "tree-sitter-hcl-1.2.0-LICENSE",
    "tree-sitter-zig-1.1.2-LICENSE",
    "tree-sitter-crystal-0.0.1-LICENSE",
    "tree-sitter-cue-0.2.0-LICENSE",
    "tree-sitter-pony-0.0.3-LICENSE",
    "tree-sitter-fish-3.7.0-LICENSE",
    "tree-sitter-nim-0.6.2-LICENSE",
    "tree-sitter-graphql-0.0.1-LICENSE",
    "tree-sitter-elixir-0.3.5-LICENSE",
    "tree-sitter-proto-0.0.1-LICENSE",
    "tree-sitter-thrift-0.5.0-LICENSE",
    "tree-sitter-capnp-1.5.0-LICENSE",
    "tree-sitter-rocq-0.2.0-LICENSE-DECLARATIONS.json",
    "tree-sitter-rocq-0.2.0-MIT-REFERENCE.txt",
    "tree-sitter-rocq-0.2.0-SPDX-MIT-REFERENCE.json",
    "tree-sitter-rocq-0.2.0-SOURCE-ORIGIN.json",
    "tree-sitter-rocq-0.2.0-LOCAL-SOURCE.md",
    "tree-sitter-eiffel-1.0.0-LICENSE",
    "tree-sitter-clojure-0.0.8-COPYING",
    "tree-sitter-racket-0.25.0-LICENSE",
    "tree-sitter-vhdl-2.0.3-LICENSE",
    "tree-sitter-systemverilog-0.4.1-LICENSE",
    "tree-sitter-v-0.0.6-LICENSE",
    "tree-sitter-cmake-0.7.5-LICENSE",
    "tree-sitter-julia-0.25.0-LICENSE",
    "tree-sitter-xml-0.7.0-LICENSE",
    "tree-sitter-glimmer-0.0.1-LICENSE",
    "tree-sitter-0.26.11-LICENSE",
    "tree-sitter-wgsl-0.0.9-LICENSE.md",
    "tree-sitter-wgsl-0.0.9-GPUWeb-BSD-LICENSE.txt",
    "tree-sitter-wgsl-0.0.9-W3C-LICENSE.html",
    "tree-sitter-wgsl-0.0.9-Tree-sitter-MIT-LICENSE",
    "tree-sitter-wgsl-0.0.9-PATCHES.md",
    "Unicode-XID-16.0.0-LICENSE",
    "dekobon-tree-sitter-groovy-0.2.0-LICENSE-APACHE",
    "dekobon-tree-sitter-groovy-0.2.0-LICENSE-MIT",
    "tree-sitter-nix-0.3.0-LICENSE",
    "tree-sitter-objc-3.0.2-LICENSE",
    "tree-sitter-objc-3.0.2-LICENSE-C",
    "tree-sitter-astro-next-0.1.1-LICENSE",
    "tree-sitter-astro-next-0.1.1-LICENSE-MIT",
    "tree-sitter-html-0.23.2-LICENSE",
    "tree-sitter-yaml-0.7.2-LICENSE",
    "tree-sitter-bash-0.25.1-LICENSE",
    "tree-sitter-cpp-0.23.4-LICENSE",
    "tree-sitter-css-0.25.0-LICENSE",
    "tree-sitter-java-0.23.5-LICENSE",
    "tree-sitter-json-0.24.8-LICENSE",
    "tree-sitter-kotlin-ng-1.1.0-LICENSE",
    "tree-sitter-lua-0.5.0-LICENSE",
    "tree-sitter-ruby-0.23.1-LICENSE",
    "tree-sitter-swift-0.7.3-LICENSE",
    "tree-sitter-toml-ng-0.7.0-LICENSE",
    "tree-sitter-typescript-0.23.2-LICENSE",
    "tree-sitter-scheme-0.24.7-1-LICENSE",
    "tree-sitter-pascal-0.10.2-LICENSE",
    "tree-sitter-sas-0.4.2-LICENSE",
    "tree-sitter-ocaml-0.25.0-LICENSE",
];
const EXPECTED_WEB_ASSET_TREE: &str = "rootlight-web-ui";
const EXPECTED_WEB_ASSET_DESTINATION: &str = "share/rootlight/web";
const EXPECTED_WEB_ASSET_MANIFEST: &str = "asset-manifest.json";
const WEB_ASSET_MANIFEST_SCHEMA: u32 = 1;
const EXPECTED_WEB_NOTICE: &str = "rootlight-web-third-party";
const EXPECTED_WEB_NOTICE_DESTINATION: &str = "licenses/rootlight-web-third-party-notices.txt";

#[derive(Debug)]
pub(crate) struct BuildOptions {
    target: String,
    version: String,
    source_revision: String,
    bin_dir: PathBuf,
    web_assets_dir: PathBuf,
    web_notices: PathBuf,
    typescript_compiler_dir: Option<PathBuf>,
    output_dir: PathBuf,
}

impl BuildOptions {
    pub(crate) fn parse(args: &mut impl Iterator<Item = String>) -> Result<Self, PackageError> {
        let mut target = None;
        let mut version = None;
        let mut source_revision = None;
        let mut bin_dir = None;
        let mut web_assets_dir = None;
        let mut web_notices = None;
        let mut typescript_compiler_dir = None;
        let mut output_dir = None;

        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| PackageError::MissingFlagValue(flag.clone()))?;
            match flag.as_str() {
                "--target" => assign_once(&mut target, value, "--target")?,
                "--version" => assign_once(&mut version, value, "--version")?,
                "--source-revision" => {
                    assign_once(&mut source_revision, value, "--source-revision")?;
                }
                "--bin-dir" => assign_once(&mut bin_dir, PathBuf::from(value), "--bin-dir")?,
                "--web-assets-dir" => {
                    assign_once(
                        &mut web_assets_dir,
                        PathBuf::from(value),
                        "--web-assets-dir",
                    )?;
                }
                "--web-notices" => {
                    assign_once(&mut web_notices, PathBuf::from(value), "--web-notices")?;
                }
                "--typescript-compiler-dir" => assign_once(
                    &mut typescript_compiler_dir,
                    PathBuf::from(value),
                    "--typescript-compiler-dir",
                )?,
                "--output-dir" => {
                    assign_once(&mut output_dir, PathBuf::from(value), "--output-dir")?;
                }
                _ => return Err(PackageError::UnexpectedArgument(flag)),
            }
        }

        Ok(Self {
            target: target.ok_or(PackageError::MissingRequiredFlag("--target"))?,
            version: version.ok_or(PackageError::MissingRequiredFlag("--version"))?,
            source_revision: source_revision
                .ok_or(PackageError::MissingRequiredFlag("--source-revision"))?,
            bin_dir: bin_dir.ok_or(PackageError::MissingRequiredFlag("--bin-dir"))?,
            web_assets_dir: web_assets_dir
                .ok_or(PackageError::MissingRequiredFlag("--web-assets-dir"))?,
            web_notices: web_notices.ok_or(PackageError::MissingRequiredFlag("--web-notices"))?,
            typescript_compiler_dir,
            output_dir: output_dir.ok_or(PackageError::MissingRequiredFlag("--output-dir"))?,
        })
    }
}

#[derive(Debug)]
pub(crate) struct SmokeOptions {
    baseline_archive: PathBuf,
    archive: PathBuf,
    source_revision: String,
    output: PathBuf,
}

#[derive(Debug)]
pub(crate) struct VerifyOptions {
    archive: PathBuf,
}

impl VerifyOptions {
    pub(crate) fn parse(args: &mut impl Iterator<Item = String>) -> Result<Self, PackageError> {
        match (args.next(), args.next(), args.next()) {
            (Some(flag), Some(archive), None) if flag == "--archive" => Ok(Self {
                archive: PathBuf::from(archive),
            }),
            (Some(flag), None, None) if flag == "--archive" => {
                Err(PackageError::MissingFlagValue(flag))
            }
            (Some(argument), _, _) => Err(PackageError::UnexpectedArgument(argument)),
            (None, _, _) => Err(PackageError::MissingRequiredFlag("--archive")),
        }
    }
}

impl SmokeOptions {
    pub(crate) fn parse(args: &mut impl Iterator<Item = String>) -> Result<Self, PackageError> {
        let mut baseline_archive = None;
        let mut archive = None;
        let mut source_revision = None;
        let mut output = None;
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| PackageError::MissingFlagValue(flag.clone()))?;
            match flag.as_str() {
                "--baseline-archive" => {
                    assign_once(
                        &mut baseline_archive,
                        PathBuf::from(value),
                        "--baseline-archive",
                    )?;
                }
                "--archive" => assign_once(&mut archive, PathBuf::from(value), "--archive")?,
                "--source-revision" => {
                    assign_once(&mut source_revision, value, "--source-revision")?;
                }
                "--output" => assign_once(&mut output, PathBuf::from(value), "--output")?,
                _ => return Err(PackageError::UnexpectedArgument(flag)),
            }
        }
        Ok(Self {
            baseline_archive: baseline_archive
                .ok_or(PackageError::MissingRequiredFlag("--baseline-archive"))?,
            archive: archive.ok_or(PackageError::MissingRequiredFlag("--archive"))?,
            source_revision: source_revision
                .ok_or(PackageError::MissingRequiredFlag("--source-revision"))?,
            output: output.ok_or(PackageError::MissingRequiredFlag("--output"))?,
        })
    }
}

pub(crate) fn check() -> Result<(), PackageError> {
    let workspace = workspace_root()?;
    let spec = load_spec(&workspace)?;
    validate_spec(&workspace, &spec)?;
    println!(
        "package contract passed for {} binaries and {} platform targets",
        spec.binaries.len(),
        spec.platforms.len()
    );
    Ok(())
}

pub(crate) fn build(options: &BuildOptions) -> Result<(), PackageError> {
    let workspace = workspace_root()?;
    let spec = load_spec(&workspace)?;
    validate_spec(&workspace, &spec)?;
    let version = parse_version(&options.version)?;
    validate_source_revision(&options.source_revision)?;
    let platform = platform_for(&spec, &options.target)?;
    installed::verify_cli_source_revision(
        &options
            .bin_dir
            .join(format!("rootlight{}", platform.executable_suffix)),
        &options.source_revision,
    )?;
    let outcome = build_archive(
        &workspace,
        &spec,
        ArchiveBuild {
            platform,
            version: &version,
            source_revision: &options.source_revision,
            bin_dir: &options.bin_dir,
            web_assets_dir: &options.web_assets_dir,
            web_notices: &options.web_notices,
            typescript_compiler_dir: options.typescript_compiler_dir.as_deref(),
            output_dir: &options.output_dir,
        },
    )?;
    println!(
        "built {} ({} bytes, sha256 {}, blake3 {})",
        outcome.archive.display(),
        outcome.bytes,
        outcome.sha256,
        outcome.blake3
    );
    Ok(())
}

pub(crate) fn smoke(options: &SmokeOptions) -> Result<(), PackageError> {
    let workspace = workspace_root()?;
    let spec = load_spec(&workspace)?;
    validate_spec(&workspace, &spec)?;
    validate_source_revision(&options.source_revision)?;
    let report = exercise_install_lifecycle(options)?;
    let mut bytes = serde_json::to_vec_pretty(&report).map_err(PackageError::SerializeManifest)?;
    bytes.push(b'\n');
    let parent = options
        .output
        .parent()
        .ok_or_else(|| PackageError::InvalidInput {
            path: options.output.clone(),
            detail: "lifecycle output has no parent directory".to_owned(),
        })?;
    prepare_output_dir(parent)?;
    persist_new_file(&options.output, &bytes)?;
    println!(
        "exact package lifecycle passed for {}",
        report.candidate_target
    );
    Ok(())
}

pub(crate) fn verify(options: &VerifyOptions) -> Result<(), PackageError> {
    let archive_name = options
        .archive
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| PackageError::InvalidInput {
            path: options.archive.clone(),
            detail: "archive must have a UTF-8 filename".to_owned(),
        })?;
    let (sha256, blake3) = archive_digests(&options.archive)?;
    verify_checksum_sidecar(&options.archive, archive_name, "sha256", &sha256)?;
    verify_checksum_sidecar(&options.archive, archive_name, "blake3", &blake3)?;
    println!(
        "verified {} (sha256 {}, blake3 {})",
        options.archive.display(),
        sha256,
        blake3
    );
    Ok(())
}

fn archive_digests(path: &Path) -> Result<(String, String), PackageError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| PackageError::InputIo {
        path: path.to_path_buf(),
        error,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PackageError::InvalidInput {
            path: path.to_path_buf(),
            detail: "archive must be a regular non-symlink file".to_owned(),
        });
    }
    if metadata.len() > MAX_ARCHIVE_BYTES {
        return Err(PackageError::InputTooLarge {
            path: path.to_path_buf(),
            maximum: MAX_ARCHIVE_BYTES,
        });
    }
    let file = File::open(path).map_err(|error| PackageError::InputIo {
        path: path.to_path_buf(),
        error,
    })?;
    let mut reader = file.take(MAX_ARCHIVE_BYTES.saturating_add(1));
    let mut sha256 = Sha256::new();
    let mut blake3 = blake3::Hasher::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| PackageError::InputIo {
                path: path.to_path_buf(),
                error,
            })?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(u64::try_from(read).unwrap_or(u64::MAX))
            .ok_or_else(|| PackageError::InputTooLarge {
                path: path.to_path_buf(),
                maximum: MAX_ARCHIVE_BYTES,
            })?;
        if total > MAX_ARCHIVE_BYTES {
            return Err(PackageError::InputTooLarge {
                path: path.to_path_buf(),
                maximum: MAX_ARCHIVE_BYTES,
            });
        }
        sha256.update(&buffer[..read]);
        blake3.update(&buffer[..read]);
    }
    Ok((
        rootlight_encoding::HEXLOWER.encode(&sha256.finalize()),
        blake3.finalize().to_hex().to_string(),
    ))
}

fn assign_once<T>(slot: &mut Option<T>, value: T, flag: &'static str) -> Result<(), PackageError> {
    if slot.replace(value).is_some() {
        return Err(PackageError::DuplicateFlag(flag));
    }
    Ok(())
}

fn workspace_root() -> Result<PathBuf, PackageError> {
    let mut candidate = std::env::current_dir().map_err(PackageError::WorkingDir)?;
    for _ in 0..8 {
        if candidate.join("Cargo.toml").is_file() && candidate.join(SPEC_PATH).is_file() {
            return Ok(candidate);
        }
        if !candidate.pop() {
            break;
        }
    }
    Err(PackageError::InvalidSpec(
        "run package tooling from within the workspace".to_owned(),
    ))
}

fn load_spec(workspace: &Path) -> Result<PackageSpec, PackageError> {
    let path = workspace.join(SPEC_PATH);
    let bytes = read_regular_bounded(&path, MAX_SPEC_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|error| PackageError::InvalidUtf8 {
        path: path.clone(),
        error,
    })?;
    toml::from_str(text).map_err(PackageError::ParseSpec)
}

fn validate_spec(workspace: &Path, spec: &PackageSpec) -> Result<(), PackageError> {
    if spec.schema != SPEC_SCHEMA {
        return invalid_spec(format!("schema must be {SPEC_SCHEMA}"));
    }
    if spec.autostart_default != "disabled" {
        return invalid_spec("daemon autostart must be disabled by default");
    }
    if spec.user_data_policy != "preserve" {
        return invalid_spec("package uninstall must preserve user data");
    }
    validate_relative_path(&spec.ownership_manifest)?;
    validate_relative_path(&spec.active_version_file)?;
    validate_resource_id(&spec.launcher_binary)?;
    validate_resource_id(&spec.mcp_launcher_binary)?;
    validate_relative_path(&spec.versions_directory)?;
    validate_relative_path(&spec.launcher_directory)?;
    validate_relative_path(&spec.update_lock_file)?;
    validate_relative_path(&spec.update_transaction_file)?;
    if spec.launcher_binary != EXPECTED_LAUNCHER {
        return invalid_spec("launcher binary must match the workspace launcher");
    }
    if spec.mcp_launcher_binary != EXPECTED_MCP_LAUNCHER {
        return invalid_spec("MCP launcher binary must match the workspace MCP launcher");
    }
    let state_paths = [
        spec.ownership_manifest.as_str(),
        spec.active_version_file.as_str(),
        spec.update_lock_file.as_str(),
        spec.update_transaction_file.as_str(),
    ];
    if state_paths
        .iter()
        .enumerate()
        .any(|(index, path)| state_paths[index + 1..].contains(path))
    {
        return invalid_spec("package state paths must be distinct");
    }
    if spec.versions_directory == spec.launcher_directory
        || spec
            .versions_directory
            .starts_with(&format!("{}/", spec.launcher_directory))
        || spec
            .launcher_directory
            .starts_with(&format!("{}/", spec.versions_directory))
    {
        return invalid_spec("version payloads and stable launchers must use disjoint directories");
    }
    if !(2..=8).contains(&spec.retained_versions) {
        return invalid_spec("retained versions must preserve active and last-good payloads");
    }
    if !(1024..=u64::from(u32::MAX)).contains(&spec.maximum_binary_bytes) {
        return invalid_spec("maximum binary size is outside the supported range");
    }
    if spec.asset_trees.len() != 1 {
        return invalid_spec("package must declare exactly one web asset tree");
    }
    let asset_tree = &spec.asset_trees[0];
    validate_resource_id(&asset_tree.name)?;
    validate_relative_path(&asset_tree.destination)?;
    validate_resource_id(&asset_tree.manifest)?;
    if asset_tree.name != EXPECTED_WEB_ASSET_TREE
        || asset_tree.destination != EXPECTED_WEB_ASSET_DESTINATION
        || asset_tree.manifest != EXPECTED_WEB_ASSET_MANIFEST
        || !(2..=2_048).contains(&asset_tree.maximum_files)
        || !(1024..=128 * 1024 * 1024).contains(&asset_tree.maximum_total_bytes)
        || !(1024..=16 * 1024 * 1024).contains(&asset_tree.maximum_file_bytes)
        || asset_tree.maximum_file_bytes > asset_tree.maximum_total_bytes
    {
        return invalid_spec("web asset tree identity or bounds differ from the release contract");
    }
    if spec.generated_notices.len() != 1 {
        return invalid_spec("package must declare exactly one generated web notice");
    }
    let notice = &spec.generated_notices[0];
    validate_resource_id(&notice.name)?;
    validate_relative_path(&notice.destination)?;
    if notice.name != EXPECTED_WEB_NOTICE
        || notice.destination != EXPECTED_WEB_NOTICE_DESTINATION
        || !(1024..=8 * 1024 * 1024).contains(&notice.maximum_bytes)
    {
        return invalid_spec("generated web notice identity or bounds differ");
    }

    let binary_names = spec
        .binaries
        .iter()
        .map(|binary| binary.name.as_str())
        .collect::<Vec<_>>();
    if binary_names != EXPECTED_BINARIES {
        return invalid_spec("binary inventory must be sorted and complete");
    }
    for binary in &spec.binaries {
        validate_resource_id(&binary.name)?;
        if binary.unix_mode != 0o755 {
            return invalid_spec(format!("{} must use mode 0755", binary.name));
        }
    }
    let targets = spec
        .platforms
        .iter()
        .map(|platform| platform.target.as_str())
        .collect::<Vec<_>>();
    if targets != EXPECTED_TARGETS {
        return invalid_spec("platform inventory must be sorted and complete");
    }
    for platform in &spec.platforms {
        let expected_suffix = if platform.target.contains("windows") {
            ".exe"
        } else {
            ""
        };
        if platform.executable_suffix != expected_suffix {
            return invalid_spec(format!(
                "{} has an invalid executable suffix",
                platform.target
            ));
        }
        validate_resource_id(&platform.autostart_resource)?;
        if !matches!(
            platform.autostart_kind.as_str(),
            "launchd_user_agent" | "systemd_user_unit" | "windows_scheduled_task"
        ) {
            return invalid_spec(format!(
                "{} has an unsupported autostart kind",
                platform.target
            ));
        }
        validate_relative_path(&platform.autostart_source)?;
        if !platform
            .autostart_source
            .starts_with("packaging/autostart/")
        {
            return invalid_spec(format!(
                "{} autostart template must remain below packaging/autostart",
                platform.target
            ));
        }
        read_regular_bounded(
            &workspace.join(&platform.autostart_source),
            MAX_TEMPLATE_BYTES,
        )?;
    }
    read_regular_bounded(&workspace.join("LICENSE"), MAX_LICENSE_BYTES)?;
    Ok(())
}

fn platform_for<'a>(spec: &'a PackageSpec, target: &str) -> Result<&'a PlatformSpec, PackageError> {
    spec.platforms
        .iter()
        .find(|platform| platform.target == target)
        .ok_or_else(|| PackageError::UnsupportedTarget(target.to_owned()))
}

fn parse_version(value: &str) -> Result<Version, PackageError> {
    let version =
        Version::parse(value).map_err(|error| PackageError::InvalidVersion(error.to_string()))?;
    if version.to_string() != value {
        return Err(PackageError::InvalidVersion(
            "version must use canonical SemVer spelling".to_owned(),
        ));
    }
    Ok(version)
}

struct ArchiveBuild<'a> {
    platform: &'a PlatformSpec,
    version: &'a Version,
    source_revision: &'a str,
    bin_dir: &'a Path,
    web_assets_dir: &'a Path,
    web_notices: &'a Path,
    typescript_compiler_dir: Option<&'a Path>,
    output_dir: &'a Path,
}

fn distribution_license_path(workspace: &Path, filename: &str) -> PathBuf {
    // Read retained vendor notices directly instead of maintaining a second copy.
    match filename {
        "tree-sitter-hack-0.0.4-LICENSE" => {
            workspace.join("third_party/tree-sitter-hack-0.0.4/LICENSE")
        }
        "tree-sitter-hack-0.0.4-LICENSE.TREE-SITTER" => {
            workspace.join("third_party/tree-sitter-hack-0.0.4/LICENSE.TREE-SITTER")
        }
        "tree-sitter-actionscript-0.1.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-actionscript-0.1.0/LICENSE")
        }
        "tree-sitter-actionscript-0.1.0-LICENSE.RILERAN" => {
            workspace.join("third_party/tree-sitter-actionscript-0.1.0/LICENSE.RILERAN")
        }
        "tree-sitter-actionscript-0.1.0-LICENSE.JAVASCRIPT" => {
            workspace.join("third_party/tree-sitter-actionscript-0.1.0/LICENSE.JAVASCRIPT")
        }
        "tree-sitter-actionscript-0.1.0-LICENSE.TREE-SITTER" => {
            workspace.join("third_party/tree-sitter-actionscript-0.1.0/LICENSE.TREE-SITTER")
        }
        "tree-sitter-ron-0.2.0-LICENSE-MIT" => {
            workspace.join("third_party/tree-sitter-ron-0.2.0/LICENSE-MIT")
        }
        "tree-sitter-ron-0.2.0-LICENSE-APACHE" => {
            workspace.join("third_party/tree-sitter-ron-0.2.0/LICENSE-APACHE")
        }
        "tree-sitter-wesl-0.1.0-COPYRIGHT" => {
            workspace.join("third_party/tree-sitter-wesl-0.1.0/COPYRIGHT")
        }
        "tree-sitter-wesl-0.1.0-LICENSE-MIT" => {
            workspace.join("third_party/tree-sitter-wesl-0.1.0/LICENSE-MIT")
        }
        "tree-sitter-wesl-0.1.0-LICENSE-APACHE" => {
            workspace.join("third_party/tree-sitter-wesl-0.1.0/LICENSE-APACHE")
        }
        "tree-sitter-wesl-0.1.0-LICENSE-W3C.md" => {
            workspace.join("third_party/tree-sitter-wesl-0.1.0/LICENSE-W3C.md")
        }
        "tree-sitter-dockerfile-0.2.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-dockerfile-0.2.0/LICENSE")
        }
        "tree-sitter-coffeescript-1.0.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-coffeescript-1.0.0/LICENSE")
        }
        "tree-sitter-meson-1.0.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-meson-1.0.0/LICENSE")
        }
        "tree-sitter-gdscript-6.1.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-gdscript-6.1.0/LICENSE")
        }
        "tree-sitter-hare-1.0.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-hare-1.0.0/LICENSE")
        }
        "tree-sitter-ring-1.1.1-LICENSE" => {
            workspace.join("third_party/tree-sitter-ring-1.1.1/LICENSE")
        }
        "flux-source-parser-0.1.0-LICENSE" => workspace
            .join("source-inputs/producers/flux-9eb12f7f4702875e79189789cf9b3ac560499c11/LICENSE"),
        "tree-sitter-graphql-0.0.1-LICENSE" => {
            workspace.join("third_party/tree-sitter-graphql-0.0.1/LICENSE")
        }
        "tree-sitter-proto-0.0.1-LICENSE" => {
            workspace.join("third_party/tree-sitter-proto-0.0.1/LICENSE")
        }
        "tree-sitter-thrift-0.5.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-thrift-0.5.0/LICENSE")
        }
        "tree-sitter-elixir-0.3.5-LICENSE" => {
            workspace.join("third_party/tree-sitter-elixir-0.3.5/LICENSE")
        }
        "tree-sitter-capnp-1.5.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-capnp-1.5.0/LICENSE")
        }
        "tree-sitter-rocq-0.2.0-LICENSE-DECLARATIONS.json" => {
            workspace.join("third_party/tree-sitter-rocq-0.2.0/upstream/license-declarations.json")
        }
        "tree-sitter-rocq-0.2.0-MIT-REFERENCE.txt" => {
            workspace.join("third_party/tree-sitter-rocq-0.2.0/LICENSE-MIT-REFERENCE.txt")
        }
        "tree-sitter-rocq-0.2.0-SPDX-MIT-REFERENCE.json" => {
            workspace.join("third_party/tree-sitter-rocq-0.2.0/upstream/spdx-MIT-reference.json")
        }
        "tree-sitter-rocq-0.2.0-SOURCE-ORIGIN.json" => {
            workspace.join("third_party/tree-sitter-rocq-0.2.0/upstream/source-origin.json")
        }
        "tree-sitter-rocq-0.2.0-LOCAL-SOURCE.md" => {
            workspace.join("third_party/tree-sitter-rocq-0.2.0/LOCAL-SOURCE.md")
        }
        "tree-sitter-scheme-0.24.7-1-LICENSE" => {
            workspace.join("third_party/tree-sitter-scheme-0.24.7-1/upstream/LICENSE")
        }
        "tree-sitter-pascal-0.10.2-LICENSE" => {
            workspace.join("third_party/tree-sitter-pascal-0.10.2/LICENSE")
        }
        "tree-sitter-sas-0.4.2-LICENSE" => {
            workspace.join("third_party/tree-sitter-sas-0.4.2/LICENSE")
        }
        "tree-sitter-ocaml-0.25.0-LICENSE" => {
            workspace.join("third_party/tree-sitter-ocaml-0.25.0/LICENSE")
        }
        _ => workspace.join("adapters/licenses").join(filename),
    }
}

fn build_archive(
    workspace: &Path,
    spec: &PackageSpec,
    build: ArchiveBuild<'_>,
) -> Result<BuildOutcome, PackageError> {
    prepare_output_dir(build.output_dir)?;
    let web_assets = collect_web_assets(build.web_assets_dir, &spec.asset_trees[0])?;
    let compiler = collect_typescript_compiler(build.platform, build.typescript_compiler_dir)?;
    let mut entries = Vec::with_capacity(
        spec.binaries.len() + DISTRIBUTION_LICENSES.len() + web_assets.len() + 6,
    );
    for binary in &spec.binaries {
        let filename = format!("{}{}", binary.name, build.platform.executable_suffix);
        let source = build.bin_dir.join(&filename);
        let bytes = read_regular_bounded(&source, spec.maximum_binary_bytes)?;
        entries.push(ArchiveEntry::new(
            format!("bin/{filename}"),
            "binary",
            binary.unix_mode,
            bytes,
        )?);
    }
    let launcher_filename = format!(
        "{}{}",
        spec.launcher_binary, build.platform.executable_suffix
    );
    let launcher_path = format!("launcher/{launcher_filename}");
    entries.push(ArchiveEntry::new(
        launcher_path.clone(),
        "launcher",
        0o755,
        read_regular_bounded(
            &build.bin_dir.join(&launcher_filename),
            spec.maximum_binary_bytes,
        )?,
    )?);
    let mcp_launcher_filename = format!(
        "{}{}",
        spec.mcp_launcher_binary, build.platform.executable_suffix
    );
    let mcp_launcher_path = format!("launcher/{mcp_launcher_filename}");
    entries.push(ArchiveEntry::new(
        mcp_launcher_path.clone(),
        "mcp_launcher",
        0o755,
        read_regular_bounded(
            &build.bin_dir.join(&mcp_launcher_filename),
            spec.maximum_binary_bytes,
        )?,
    )?);
    let template_name = Path::new(&build.platform.autostart_source)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            PackageError::InvalidSpec("autostart template has no UTF-8 basename".to_owned())
        })?;
    entries.push(ArchiveEntry::new(
        format!("autostart/{template_name}"),
        "autostart_template",
        0o644,
        read_regular_bounded(
            &workspace.join(&build.platform.autostart_source),
            MAX_TEMPLATE_BYTES,
        )?,
    )?);
    entries.push(ArchiveEntry::new(
        "LICENSE".to_owned(),
        "license",
        0o644,
        read_regular_bounded(&workspace.join("LICENSE"), MAX_LICENSE_BYTES)?,
    )?);
    entries.push(ArchiveEntry::new(
        "NOTICE".to_owned(),
        "notice",
        0o644,
        read_regular_bounded(&workspace.join("NOTICE"), MAX_NOTICE_BYTES)?,
    )?);
    for filename in DISTRIBUTION_LICENSES {
        entries.push(ArchiveEntry::new(
            format!("licenses/{filename}"),
            "third_party_license",
            0o644,
            read_regular_bounded(
                &distribution_license_path(workspace, filename),
                MAX_THIRD_PARTY_LICENSE_BYTES,
            )?,
        )?);
    }
    let web_notice = &spec.generated_notices[0];
    let web_notice_bytes = read_regular_bounded(build.web_notices, web_notice.maximum_bytes)?;
    if web_notice_bytes.is_empty() {
        return Err(PackageError::InvalidInput {
            path: build.web_notices.to_path_buf(),
            detail: "generated web notice must not be empty".to_owned(),
        });
    }
    entries.push(ArchiveEntry::new(
        web_notice.destination.clone(),
        "third_party_license",
        0o644,
        web_notice_bytes,
    )?);
    entries.extend(web_assets);
    entries.extend(compiler);
    entries.sort_by(|left, right| left.path.cmp(&right.path));

    let manifest = ArchiveManifest {
        schema: ARCHIVE_SCHEMA,
        target: &build.platform.target,
        version: &build.version.to_string(),
        source_revision: build.source_revision,
        autostart_default: &spec.autostart_default,
        autostart_kind: &build.platform.autostart_kind,
        autostart_resource: &build.platform.autostart_resource,
        user_data_policy: &spec.user_data_policy,
        ownership_manifest: &spec.ownership_manifest,
        active_version_file: &spec.active_version_file,
        launcher_binary: &launcher_path,
        mcp_launcher_binary: &mcp_launcher_path,
        versions_directory: &spec.versions_directory,
        launcher_directory: &spec.launcher_directory,
        update_lock_file: &spec.update_lock_file,
        update_transaction_file: &spec.update_transaction_file,
        retained_versions: spec.retained_versions,
        entries: entries.iter().map(ArchiveEntry::manifest).collect(),
    };
    let mut manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(PackageError::SerializeManifest)?;
    manifest_bytes.push(b'\n');
    if u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
        return Err(PackageError::ManifestTooLarge);
    }
    entries.push(ArchiveEntry::new(
        "package-manifest.json".to_owned(),
        "manifest",
        0o644,
        manifest_bytes,
    )?);
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let archive_bytes = encode_zip(&entries)?;
    let sha256 = sha256(&archive_bytes);
    let blake3 = blake3_hex(&archive_bytes);
    let archive_name = format!("rootlight-{}-{}.zip", build.version, build.platform.target);
    let archive_path = build.output_dir.join(&archive_name);
    persist_new_file(&archive_path, &archive_bytes)?;
    persist_checksum_sidecar(build.output_dir, &archive_name, "sha256", &sha256)?;
    persist_checksum_sidecar(build.output_dir, &archive_name, "blake3", &blake3)?;

    Ok(BuildOutcome {
        archive: archive_path,
        bytes: archive_bytes.len(),
        sha256,
        blake3,
    })
}

fn collect_typescript_compiler(
    platform: &PlatformSpec,
    directory: Option<&Path>,
) -> Result<Vec<ArchiveEntry>, PackageError> {
    let Some(directory) = directory else {
        return Ok(Vec::new());
    };
    if platform.target != typescript_package::TARGET {
        return invalid_spec("typescript compiler payload is only supported for windows x64");
    }
    let files =
        typescript_package::verify(directory).map_err(|error| PackageError::InvalidInput {
            path: directory.to_path_buf(),
            detail: error.to_string(),
        })?;
    files
        .into_iter()
        .map(|file| {
            ArchiveEntry::new(
                format!("{}/{}", typescript_package::DESTINATION, file.entry.path),
                typescript_package::ARCHIVE_KIND,
                0o644,
                file.bytes,
            )
        })
        .collect()
}

fn collect_web_assets(
    root: &Path,
    spec: &AssetTreeSpec,
) -> Result<Vec<ArchiveEntry>, PackageError> {
    let root_metadata = fs::symlink_metadata(root).map_err(|error| PackageError::InputIo {
        path: root.to_path_buf(),
        error,
    })?;
    if !root_metadata.is_dir() || is_link_or_reparse(&root_metadata) {
        return Err(PackageError::InvalidInput {
            path: root.to_path_buf(),
            detail: "web asset root must be a non-link directory".to_owned(),
        });
    }

    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeMap::new();
    let mut total_bytes = 0_u64;
    while let Some(directory) = pending.pop() {
        let mut children = fs::read_dir(&directory)
            .map_err(|error| PackageError::InputIo {
                path: directory.clone(),
                error,
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| PackageError::InputIo {
                path: directory.clone(),
                error,
            })?;
        children.sort_by_key(fs::DirEntry::file_name);
        for child in children.into_iter().rev() {
            let path = child.path();
            let metadata = fs::symlink_metadata(&path).map_err(|error| PackageError::InputIo {
                path: path.clone(),
                error,
            })?;
            if is_link_or_reparse(&metadata) {
                return Err(PackageError::InvalidInput {
                    path,
                    detail: "web asset tree contains a link or reparse point".to_owned(),
                });
            }
            if metadata.is_dir() {
                pending.push(path);
                continue;
            }
            if !metadata.is_file() {
                return Err(PackageError::InvalidInput {
                    path,
                    detail: "web asset tree contains an unsupported file type".to_owned(),
                });
            }
            if files.len() >= spec.maximum_files {
                return Err(PackageError::InvalidInput {
                    path: root.to_path_buf(),
                    detail: "web asset tree exceeds its file-count limit".to_owned(),
                });
            }
            if metadata.len() == 0 || metadata.len() > spec.maximum_file_bytes {
                return Err(PackageError::InvalidInput {
                    path,
                    detail: "web asset file is empty or oversized".to_owned(),
                });
            }
            total_bytes = total_bytes
                .checked_add(metadata.len())
                .filter(|bytes| *bytes <= spec.maximum_total_bytes)
                .ok_or_else(|| PackageError::InvalidInput {
                    path: root.to_path_buf(),
                    detail: "web asset tree exceeds its total-byte limit".to_owned(),
                })?;
            let relative = web_asset_relative_path(root, &path)?;
            let bytes = read_regular_bounded(&path, spec.maximum_file_bytes)?;
            if files.insert(relative, bytes).is_some() {
                return Err(PackageError::InvalidInput {
                    path,
                    detail: "web asset tree contains a duplicate path".to_owned(),
                });
            }
        }
    }

    let manifest_bytes =
        files
            .remove(&spec.manifest)
            .ok_or_else(|| PackageError::InvalidInput {
                path: root.to_path_buf(),
                detail: "web asset manifest is missing".to_owned(),
            })?;
    let manifest: WebAssetManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| PackageError::InvalidInput {
            path: root.join(&spec.manifest),
            detail: "web asset manifest is invalid".to_owned(),
        })?;
    if manifest.schema_version != WEB_ASSET_MANIFEST_SCHEMA
        || manifest.assets.is_empty()
        || manifest.assets.len().saturating_add(1) > spec.maximum_files
    {
        return Err(PackageError::InvalidInput {
            path: root.join(&spec.manifest),
            detail: "web asset manifest identity or count is invalid".to_owned(),
        });
    }

    let mut declared = BTreeSet::new();
    let mut previous = None;
    for record in &manifest.assets {
        validate_web_asset_path(&record.path)?;
        if previous.is_some_and(|path| path >= record.path.as_str())
            || !declared.insert(record.path.as_str())
        {
            return Err(PackageError::InvalidInput {
                path: root.join(&spec.manifest),
                detail: "web asset manifest paths must be unique and sorted".to_owned(),
            });
        }
        previous = Some(record.path.as_str());
        let bytes = files
            .get(&record.path)
            .ok_or_else(|| PackageError::InvalidInput {
                path: root.join(&record.path),
                detail: "web asset manifest references a missing file".to_owned(),
            })?;
        if record.bytes != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
            || record.sha256 != sha256(bytes)
        {
            return Err(PackageError::InvalidInput {
                path: root.join(&record.path),
                detail: "web asset manifest size or digest differs".to_owned(),
            });
        }
    }
    if files.keys().map(String::as_str).collect::<BTreeSet<_>>() != declared {
        return Err(PackageError::InvalidInput {
            path: root.to_path_buf(),
            detail: "web asset tree contains files outside its manifest".to_owned(),
        });
    }

    let mut entries = Vec::with_capacity(files.len().saturating_add(1));
    entries.push(ArchiveEntry::new(
        format!("{}/{}", spec.destination, spec.manifest),
        "web_asset",
        0o644,
        manifest_bytes,
    )?);
    for (path, bytes) in files {
        entries.push(ArchiveEntry::new(
            format!("{}/{path}", spec.destination),
            "web_asset",
            0o644,
            bytes,
        )?);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

fn web_asset_relative_path(root: &Path, path: &Path) -> Result<String, PackageError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| PackageError::InvalidInput {
            path: path.to_path_buf(),
            detail: "web asset escaped its root".to_owned(),
        })?;
    let mut components = Vec::new();
    for component in relative.components() {
        let Component::Normal(component) = component else {
            return Err(PackageError::InvalidInput {
                path: path.to_path_buf(),
                detail: "web asset path is not normalized".to_owned(),
            });
        };
        components.push(
            component
                .to_str()
                .ok_or_else(|| PackageError::InvalidInput {
                    path: path.to_path_buf(),
                    detail: "web asset path is not UTF-8".to_owned(),
                })?
                .to_owned(),
        );
    }
    let relative = components.join("/");
    validate_relative_path(&relative)?;
    Ok(relative)
}

fn validate_web_asset_path(path: &str) -> Result<(), PackageError> {
    validate_relative_path(path)?;
    if path.ends_with(".map") {
        return invalid_spec("production web assets must not contain source maps");
    }
    if path == "index.html" {
        return Ok(());
    }
    let file_name = path
        .strip_prefix("assets/")
        .filter(|name| !name.contains('/'))
        .ok_or_else(|| {
            PackageError::InvalidSpec(
                "web assets must be index.html or flat content-named assets".to_owned(),
            )
        })?;
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(stem, _extension)| stem);
    let hash = stem.rsplit_once('-').map_or(stem, |(_name, hash)| hash);
    if hash.len() < 8 || !hash.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return invalid_spec("web assets must use content-named filenames");
    }
    Ok(())
}

fn persist_checksum_sidecar(
    output_dir: &Path,
    archive_name: &str,
    algorithm: &str,
    digest: &str,
) -> Result<(), PackageError> {
    let path = output_dir.join(format!("{archive_name}.{algorithm}"));
    let line = format!("{digest}  {archive_name}\n");
    persist_new_file(&path, line.as_bytes())
}

fn verify_checksum_sidecar(
    archive: &Path,
    archive_name: &str,
    algorithm: &'static str,
    expected_digest: &str,
) -> Result<(), PackageError> {
    let sidecar = archive.with_file_name(format!("{archive_name}.{algorithm}"));
    let bytes = read_regular_bounded(&sidecar, MAX_CHECKSUM_BYTES)?;
    let expected = format!("{expected_digest}  {archive_name}\n");
    if bytes == expected.as_bytes() {
        Ok(())
    } else {
        Err(PackageError::ChecksumMismatch {
            algorithm,
            path: sidecar,
        })
    }
}

fn encode_zip(entries: &[ArchiveEntry]) -> Result<Vec<u8>, PackageError> {
    let output = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(output);
    for entry in entries {
        let options = SimpleFileOptions::default()
            .system(System::Unix)
            .compression_method(CompressionMethod::Stored)
            .unix_permissions(entry.mode);
        writer
            .start_file(&entry.path, options)
            .map_err(PackageError::Zip)?;
        writer
            .write_all(&entry.bytes)
            .map_err(PackageError::WriteArchive)?;
    }
    let output = writer.finish().map_err(PackageError::Zip)?;
    Ok(output.into_inner())
}

fn prepare_output_dir(path: &Path) -> Result<(), PackageError> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path).map_err(|error| PackageError::InputIo {
            path: path.to_path_buf(),
            error,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(PackageError::InvalidInput {
                path: path.to_path_buf(),
                detail: "output path must be a non-symlink directory".to_owned(),
            });
        }
    } else {
        fs::create_dir_all(path).map_err(|error| PackageError::InputIo {
            path: path.to_path_buf(),
            error,
        })?;
    }
    Ok(())
}

fn persist_new_file(path: &Path, bytes: &[u8]) -> Result<(), PackageError> {
    if path.exists() {
        return Err(PackageError::OutputExists(path.to_path_buf()));
    }
    let parent = path.parent().ok_or_else(|| PackageError::InvalidInput {
        path: path.to_path_buf(),
        detail: "output has no parent directory".to_owned(),
    })?;
    let mut temporary = NamedTempFile::new_in(parent).map_err(|error| PackageError::InputIo {
        path: parent.to_path_buf(),
        error,
    })?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file_mut().sync_all())
        .map_err(|error| PackageError::InputIo {
            path: path.to_path_buf(),
            error,
        })?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| PackageError::InputIo {
            path: path.to_path_buf(),
            error: error.error,
        })?;
    Ok(())
}

fn exercise_install_lifecycle(
    options: &SmokeOptions,
) -> Result<PackageLifecycleReport, PackageError> {
    let baseline_name = regular_utf8_file_name(&options.baseline_archive)?;
    let candidate_name = regular_utf8_file_name(&options.archive)?;
    let (baseline_sha256, baseline_blake3) = archive_digests(&options.baseline_archive)?;
    verify_checksum_sidecar(
        &options.baseline_archive,
        &baseline_name,
        "sha256",
        &baseline_sha256,
    )?;
    verify_checksum_sidecar(
        &options.baseline_archive,
        &baseline_name,
        "blake3",
        &baseline_blake3,
    )?;
    let (candidate_sha256, candidate_blake3) = archive_digests(&options.archive)?;
    verify_checksum_sidecar(
        &options.archive,
        &candidate_name,
        "sha256",
        &candidate_sha256,
    )?;
    verify_checksum_sidecar(
        &options.archive,
        &candidate_name,
        "blake3",
        &candidate_blake3,
    )?;
    let baseline_manifest = read_lifecycle_manifest(&options.baseline_archive)?;
    let candidate_manifest = read_lifecycle_manifest(&options.archive)?;
    if baseline_manifest.target != candidate_manifest.target
        || baseline_manifest.source_revision != options.source_revision
        || candidate_manifest.source_revision != options.source_revision
        || parse_version(&baseline_manifest.version)? >= parse_version(&candidate_manifest.version)?
    {
        return invalid_install("package lifecycle archives have incompatible identities");
    }
    let (inputs_directory, inputs, policy) =
        signed_lifecycle_inputs(&options.archive, &candidate_manifest, &candidate_sha256)?;

    let sandbox = tempfile::tempdir().map_err(PackageError::WorkingDir)?;
    let install_root = sandbox.path().join("install");
    fs::create_dir_all(install_root.join("user")).map_err(|error| PackageError::InputIo {
        path: install_root.join("user"),
        error,
    })?;
    let user_sentinel = install_root.join("user/data.bin");
    let unowned_sentinel = sandbox.path().join("unowned-resource");
    fs::write(&user_sentinel, b"user-data").map_err(|error| PackageError::InputIo {
        path: user_sentinel.clone(),
        error,
    })?;
    fs::write(&unowned_sentinel, b"unowned").map_err(|error| PackageError::InputIo {
        path: unowned_sentinel.clone(),
        error,
    })?;
    let installed = install_package_with_policy(
        &install_root,
        &options.baseline_archive,
        &baseline_sha256,
        &policy,
    )?;
    if installed.version != baseline_manifest.version
        || installed.artifact_sha256 != baseline_sha256
    {
        return invalid_install("bootstrap outcome does not match the baseline archive");
    }
    verify_installed_web_payload(&install_root, &baseline_manifest)?;
    let mut health = ProcessCandidateHealthCheck::observed();
    let catalog_state = sandbox.path().join("catalog-state");
    fs::create_dir(&catalog_state).map_err(|error| PackageError::InputIo {
        path: catalog_state.clone(),
        error,
    })?;
    let update_result = apply_update_package_with_policy(
        &install_root,
        &catalog_state,
        &inputs,
        &policy,
        &mut health,
    );
    let updated = finish_candidate_update(update_result, health.failure(), &options.output)?;
    if updated.version != candidate_manifest.version
        || updated.previous_version != baseline_manifest.version
        || updated.artifact_sha256 != candidate_sha256
    {
        return invalid_install("update outcome does not match the candidate archive");
    }
    let active_status = update_runtime_status(&install_root)?;
    if active_status.active_version != candidate_manifest.version
        || active_status.last_good_version != baseline_manifest.version
        || active_status.recovery_required
        || active_status.transaction_phase.is_some()
    {
        return invalid_install("committed update state is inconsistent");
    }
    verify_installed_web_payload(&install_root, &baseline_manifest)?;
    verify_installed_web_payload(&install_root, &candidate_manifest)?;
    probe_launcher(&install_root, Duration::from_secs(30))?;
    let installed_release = installed::exercise(
        &install_root,
        &candidate_manifest.version,
        &candidate_manifest.source_revision,
        &options.output.with_extension("mcp-vertical"),
    )?;
    let recovered_status = recover_update(&install_root)?;
    if recovered_status != active_status {
        return invalid_install("clean recovery changed committed update state");
    }
    let uninstalled = uninstall_through_installed_launcher(
        &install_root,
        versions_in_manifest(&active_status, &baseline_manifest, &candidate_manifest),
        Duration::from_secs(60),
    )?;
    if !uninstalled.user_data_preserved {
        return invalid_install("uninstall did not preserve user data");
    }
    if !user_sentinel.is_file()
        || fs::read(&user_sentinel).map_err(|error| PackageError::InputIo {
            path: user_sentinel.clone(),
            error,
        })? != b"user-data"
    {
        return invalid_install("uninstall changed user data");
    }
    if !unowned_sentinel.is_file()
        || fs::read(&unowned_sentinel).map_err(|error| PackageError::InputIo {
            path: unowned_sentinel.clone(),
            error,
        })? != b"unowned"
    {
        return invalid_install("uninstall changed an unowned filesystem resource");
    }
    for owned in ["state", "versions", "current"] {
        if install_root.join(owned).exists() {
            return invalid_install("uninstall retained an owned installation tree");
        }
    }

    let rollback_sandbox = tempfile::tempdir().map_err(PackageError::WorkingDir)?;
    let rollback_root = rollback_sandbox.path().join("install");
    install_package_with_policy(
        &rollback_root,
        &options.baseline_archive,
        &baseline_sha256,
        &policy,
    )?;
    let mut failed_health = RejectCandidateHealth;
    if apply_update_package_with_policy(
        &rollback_root,
        &catalog_state,
        &inputs,
        &policy,
        &mut failed_health,
    )
    .is_ok()
    {
        return invalid_install("a rejected candidate health check committed the update");
    }
    let rollback_status = update_runtime_status(&rollback_root)?;
    if rollback_status.active_version != baseline_manifest.version
        || rollback_status.last_good_version != baseline_manifest.version
        || rollback_status.recovery_required
        || rollback_status.transaction_phase.is_some()
        || rollback_root
            .join("versions")
            .join(&candidate_manifest.version)
            .exists()
    {
        return invalid_install("failed candidate health did not fully roll back");
    }
    verify_installed_web_payload(&rollback_root, &baseline_manifest)?;
    let rollback_recovery = recover_update(&rollback_root)?;
    if rollback_recovery != rollback_status {
        return invalid_install("post-rollback recovery changed installation state");
    }
    uninstall_package(&rollback_root)?;
    drop(inputs_directory);

    Ok(PackageLifecycleReport {
        schema: LIFECYCLE_SCHEMA,
        source_revision: options.source_revision.clone(),
        candidate_target: candidate_manifest.target,
        candidate_version: candidate_manifest.version,
        baseline_version: baseline_manifest.version,
        candidate_archive: candidate_name,
        candidate_sha256,
        baseline_archive: baseline_name,
        baseline_sha256,
        bootstrap_owned_files: installed.owned_file_count,
        committed_active_version: active_status.active_version,
        committed_last_good_version: active_status.last_good_version,
        rollback_active_version: rollback_status.active_version,
        uninstall_removed_versions: uninstalled.removed_versions,
        web_payload_owned: true,
        web_payload_version_bound: true,
        web_payload_rollback_observed: true,
        web_payload_uninstall_observed: true,
        installed_release,
        installed_command_uninstall_observed: true,
        launcher_probe_observed: true,
        candidate_health_observed: true,
        failed_health_rollback_observed: true,
        clean_recovery_observed: true,
        user_data_preserved: true,
        unowned_data_preserved: true,
    })
}

fn finish_candidate_update(
    result: Result<FilesystemUpdateOutcome, FilesystemUpdateError>,
    diagnostic: Option<CandidateHealthDiagnostic>,
    lifecycle_output: &Path,
) -> Result<FilesystemUpdateOutcome, PackageError> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            if let Some(diagnostic) = diagnostic {
                eprintln!(
                    "candidate health diagnostic: phase={} reason={} elapsed_ms={} timeout_ms={}",
                    diagnostic.phase(),
                    diagnostic.reason(),
                    diagnostic.elapsed_ms(),
                    diagnostic.timeout_ms(),
                );
                // Preserve the health failure even when the evidence directory
                // cannot accept a receipt; the source-free log remains available.
                if persist_candidate_health_failure(lifecycle_output, diagnostic).is_err() {
                    eprintln!("candidate health failure receipt could not be retained");
                }
            }
            Err(PackageError::FilesystemUpdate(error))
        }
    }
}

fn persist_candidate_health_failure(
    lifecycle_output: &Path,
    diagnostic: CandidateHealthDiagnostic,
) -> Result<(), PackageError> {
    #[derive(Serialize)]
    struct FailureReceipt {
        schema: &'static str,
        diagnostic: CandidateHealthDiagnostic,
    }

    let mut bytes = serde_json::to_vec_pretty(&FailureReceipt {
        schema: "rootlight.candidate-health-failure/1",
        diagnostic,
    })
    .map_err(PackageError::SerializeManifest)?;
    bytes.push(b'\n');
    if bytes.len() > 1024 {
        return Err(PackageError::ManifestTooLarge);
    }
    let output = lifecycle_output.with_extension("failure.json");
    let parent = output.parent().ok_or_else(|| PackageError::InvalidInput {
        path: output.clone(),
        detail: "lifecycle output has no parent directory".to_owned(),
    })?;
    prepare_output_dir(parent)?;
    persist_new_file(&output, &bytes)
}

fn verify_installed_web_payload(
    install_root: &Path,
    manifest: &LifecyclePackageManifest,
) -> Result<(), PackageError> {
    for archive_path in [
        format!(
            "bin/rootlight-web{}",
            if manifest.target.contains("windows") {
                ".exe"
            } else {
                ""
            }
        ),
        format!("{EXPECTED_WEB_ASSET_DESTINATION}/{EXPECTED_WEB_ASSET_MANIFEST}"),
        format!("{EXPECTED_WEB_ASSET_DESTINATION}/index.html"),
    ] {
        let entry = manifest
            .entries
            .iter()
            .find(|entry| entry.path == archive_path)
            .ok_or_else(|| {
                PackageError::InvalidInstall("package web payload entry is missing".to_owned())
            })?;
        let installed = install_root
            .join("versions")
            .join(&manifest.version)
            .join(&entry.path);
        let bytes = read_regular_bounded(&installed, 512 * 1024 * 1024)?;
        if sha256(&bytes) != entry.sha256 {
            return invalid_install("installed web payload digest differs from its package");
        }
    }
    Ok(())
}

fn read_lifecycle_manifest(path: &Path) -> Result<LifecyclePackageManifest, PackageError> {
    let file = File::open(path).map_err(|error| PackageError::InputIo {
        path: path.to_path_buf(),
        error,
    })?;
    let mut archive = ZipArchive::new(file).map_err(PackageError::Zip)?;
    let entry = archive
        .by_name("package-manifest.json")
        .map_err(PackageError::Zip)?;
    if !entry.is_file() || entry.size() > MAX_MANIFEST_BYTES {
        return Err(PackageError::ManifestTooLarge);
    }
    let capacity = usize::try_from(entry.size()).map_err(|_| PackageError::ManifestTooLarge)?;
    let mut bytes = Vec::with_capacity(capacity);
    entry
        .take(MAX_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(PackageError::WriteArchive)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_MANIFEST_BYTES) {
        return Err(PackageError::ManifestTooLarge);
    }
    let manifest: LifecyclePackageManifest =
        serde_json::from_slice(&bytes).map_err(PackageError::ParseArchiveManifest)?;
    if manifest.schema != ARCHIVE_SCHEMA {
        return invalid_install("package archive manifest schema is unsupported");
    }
    validate_source_revision(&manifest.source_revision)?;
    parse_version(&manifest.version)?;
    Ok(manifest)
}

fn signed_lifecycle_inputs(
    archive: &Path,
    manifest: &LifecyclePackageManifest,
    artifact_sha256: &str,
) -> Result<(tempfile::TempDir, UpdateInputPaths, TrustedUpdatePolicy), PackageError> {
    let (platform, architecture) = target_identity(&manifest.target)?;
    let archive_name = regular_utf8_file_name(archive)?;
    let archive_bytes = fs::metadata(archive)
        .map_err(|error| PackageError::InputIo {
            path: archive.to_path_buf(),
            error,
        })?
        .len();
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).map_err(|_| PackageError::RandomUnavailable)?;
    let key_pair = KeyPair::from_seed(Seed::new(seed));
    let public_key_hex = rootlight_encoding::HEXLOWER.encode(key_pair.pk.as_ref());
    let public_key =
        UpdatePublicKey::from_hex(&public_key_hex).map_err(PackageError::UpdateMetadata)?;
    let policy = TrustedUpdatePolicy::new(
        true,
        "rootlight-lifecycle-test".to_owned(),
        public_key,
        "stable".to_owned(),
        UPDATE_CATALOG_SCHEMA,
        UPDATE_PROTOCOL_MAJOR,
        UPDATE_PROTOCOL_MINOR,
        0,
    )?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PackageError::Clock)?
        .as_secs();
    let sbom = lifecycle_sbom(manifest);
    let provenance =
        lifecycle_provenance(&archive_name, artifact_sha256, &manifest.source_revision);
    let license_bundle = lifecycle_license_bundle(archive)?;
    let metadata = UpdateMetadata {
        schema_version: UPDATE_METADATA_SCHEMA_VERSION.to_owned(),
        key_id: "rootlight-lifecycle-test".to_owned(),
        version: manifest.version.clone(),
        channel: "stable".to_owned(),
        platform: platform.to_owned(),
        architecture: architecture.to_owned(),
        valid_from_unix_seconds: now.saturating_sub(60),
        expires_unix_seconds: now.checked_add(3_600).ok_or(PackageError::Clock)?,
        rollout_percentage: 100,
        artifact: ArtifactMetadata {
            file_name: archive_name,
            sha256: artifact_sha256.to_owned(),
            size_bytes: archive_bytes,
            sbom_sha256: sha256(&sbom),
            provenance_sha256: sha256(&provenance),
            license_bundle_sha256: sha256(&license_bundle),
            reproducibility: ReproducibilityLevel::BitForBit,
        },
        compatibility: UpdateCompatibility {
            minimum_catalog_schema: UPDATE_CATALOG_SCHEMA,
            maximum_catalog_schema: UPDATE_CATALOG_SCHEMA,
            protocol_major: UPDATE_PROTOCOL_MAJOR,
            minimum_protocol_minor: UPDATE_PROTOCOL_MINOR,
            maximum_protocol_minor: UPDATE_PROTOCOL_MINOR,
            migration_required_bytes: 0,
            rollback_supported: true,
            health_timeout_seconds: 30,
        },
    };
    let metadata_bytes =
        canonical_update_metadata_bytes(&metadata).map_err(PackageError::UpdateMetadata)?;
    let signature = key_pair.sk.sign(&metadata_bytes, None);
    let signature_hex = rootlight_encoding::HEXLOWER.encode(signature.as_ref());
    let artifact_signature_message =
        canonical_artifact_signature_message(&metadata).map_err(PackageError::UpdateMetadata)?;
    let artifact_signature = key_pair.sk.sign(&artifact_signature_message, None);
    let artifact_signature_hex = rootlight_encoding::HEXLOWER.encode(artifact_signature.as_ref());
    let directory = tempfile::tempdir().map_err(PackageError::WorkingDir)?;
    let metadata_path = directory.path().join("candidate.update.json");
    let metadata_signature_path = directory.path().join("candidate.update.sig");
    let artifact_signature_path = directory.path().join("candidate.artifact.sig");
    let sbom_path = directory.path().join("candidate.sbom.json");
    let provenance_path = directory.path().join("candidate.provenance.json");
    let license_bundle_path = directory.path().join("candidate.licenses.zip");
    fs::write(&metadata_path, metadata_bytes).map_err(|error| PackageError::InputIo {
        path: metadata_path.clone(),
        error,
    })?;
    for (path, bytes) in [
        (
            &metadata_signature_path,
            format!("{signature_hex}\n").into_bytes(),
        ),
        (
            &artifact_signature_path,
            format!("{artifact_signature_hex}\n").into_bytes(),
        ),
        (&sbom_path, sbom),
        (&provenance_path, provenance),
        (&license_bundle_path, license_bundle),
    ] {
        fs::write(path, bytes).map_err(|error| PackageError::InputIo {
            path: path.clone(),
            error,
        })?;
    }
    let inputs = UpdateInputPaths::new(
        metadata_path,
        metadata_signature_path,
        artifact_signature_path,
        archive.to_path_buf(),
        sbom_path,
        provenance_path,
        license_bundle_path,
    );
    Ok((directory, inputs, policy))
}

fn lifecycle_sbom(manifest: &LifecyclePackageManifest) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "components": [],
        "dependencies": [],
        "metadata": {
            "component": {
                "bom-ref": format!(
                    "urn:rootlight:distribution:{}:{}",
                    manifest.version, manifest.target
                ),
                "components": [
                    {"name": "rootlight"},
                    {"name": "rootlight-adapter-host"},
                    {"name": "rootlight-daemon"},
                    {"name": "rootlight-launcher"},
                    {"name": "rootlight-mcp"},
                    {"name": "rootlight-semantic-host"},
                    {"name": "LICENSE"},
                    {"name": "NOTICE"}
                ],
                "name": "rootlight-distribution",
                "properties": [
                    {
                        "name": "rootlight:source:revision",
                        "value": manifest.source_revision
                    },
                    {"name": "rootlight:target:triple", "value": manifest.target}
                ],
                "type": "application",
                "version": manifest.version
            },
            "properties": [
                {
                    "name": "cdx:rustc:sbom:target:triple",
                    "value": manifest.target
                },
                {"name": "rootlight:build:profile", "value": "release"},
                {
                    "name": "rootlight:source:revision",
                    "value": manifest.source_revision
                }
            ]
        },
        "specVersion": "1.5",
        "version": 1
    }))
    .expect("lifecycle SBOM uses only serializable values")
}

fn lifecycle_provenance(
    archive_name: &str,
    artifact_sha256: &str,
    source_revision: &str,
) -> Vec<u8> {
    let statement = serde_json::to_vec(&serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": archive_name,
            "digest": {"sha256": artifact_sha256}
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "resolvedDependencies": [{
                    "uri": "git+https://github.com/tomasmarekk/rootlight",
                    "digest": {"gitCommit": source_revision}
                }]
            }
        }
    }))
    .expect("lifecycle provenance uses only serializable values");
    serde_json::to_vec(&serde_json::json!({
        "dsseEnvelope": {
            "payload": rootlight_encoding::BASE64.encode(&statement),
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{"keyid": "rootlight-lifecycle-test", "sig": "local"}]
        },
        "verificationMaterial": {
            "tlogEntries": [{"logIndex": "local-lifecycle"}]
        }
    }))
    .expect("lifecycle provenance envelope uses only serializable values")
}

fn lifecycle_license_bundle(archive_path: &Path) -> Result<Vec<u8>, PackageError> {
    let archive_file = File::open(archive_path).map_err(|error| PackageError::InputIo {
        path: archive_path.to_path_buf(),
        error,
    })?;
    let mut archive = ZipArchive::new(archive_file).map_err(PackageError::Zip)?;
    let output = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(output);
    let mut names = vec![
        ("LICENSE".to_owned(), MAX_LICENSE_BYTES),
        ("NOTICE".to_owned(), MAX_NOTICE_BYTES),
    ];
    names.extend(
        DISTRIBUTION_LICENSES
            .map(|name| (format!("licenses/{name}"), MAX_THIRD_PARTY_LICENSE_BYTES)),
    );
    let compiler_members = typescript_package::entries();
    let compiler_manifest = format!("{}/compiler-manifest.json", typescript_package::DESTINATION);
    let has_compiler = archive.file_names().try_fold(false, |found, name| {
        let name = name.map_err(PackageError::Zip)?;
        Ok::<_, PackageError>(found || name == compiler_manifest)
    })?;
    if has_compiler {
        names.extend(compiler_members.into_iter().filter_map(|file| {
            (file.role == typescript_package::Role::Notice).then(|| {
                (
                    format!("{}/{}", typescript_package::DESTINATION, file.path),
                    file.bytes,
                )
            })
        }));
    }
    for (name, maximum) in names {
        let mut entry = archive.by_name(&name).map_err(PackageError::Zip)?;
        if entry.size() > maximum {
            return Err(PackageError::InputTooLarge {
                path: archive_path.to_path_buf(),
                maximum,
            });
        }
        let mut bytes = Vec::new();
        entry
            .by_ref()
            .take(maximum.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| PackageError::InputIo {
                path: archive_path.to_path_buf(),
                error,
            })?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
            return Err(PackageError::InputTooLarge {
                path: archive_path.to_path_buf(),
                maximum,
            });
        }
        writer
            .start_file(
                &name,
                SimpleFileOptions::default()
                    .system(System::Unix)
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(0o644),
            )
            .map_err(PackageError::Zip)?;
        writer
            .write_all(&bytes)
            .map_err(PackageError::WriteArchive)?;
    }
    writer
        .finish()
        .map_err(PackageError::Zip)
        .map(Cursor::into_inner)
}

fn target_identity(target: &str) -> Result<(&'static str, &'static str), PackageError> {
    match target {
        "aarch64-apple-darwin" => Ok(("macos", "aarch64")),
        "aarch64-unknown-linux-gnu" => Ok(("linux", "aarch64")),
        "x86_64-apple-darwin" => Ok(("macos", "x86_64")),
        "x86_64-pc-windows-msvc" => Ok(("windows", "x86_64")),
        "x86_64-unknown-linux-gnu" => Ok(("linux", "x86_64")),
        _ => Err(PackageError::UnsupportedTarget(target.to_owned())),
    }
}

fn regular_utf8_file_name(path: &Path) -> Result<String, PackageError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && name.len() <= 255)
        .map(str::to_owned)
        .ok_or_else(|| PackageError::InvalidInput {
            path: path.to_path_buf(),
            detail: "package archive must have a bounded UTF-8 filename".to_owned(),
        })
}

fn probe_launcher(install_root: &Path, timeout: Duration) -> Result<(), PackageError> {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let launcher = install_root
        .join("current/bin")
        .join(format!("rootlight{suffix}"));
    let mut child = Command::new(launcher)
        .arg("--update-health-probe")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(PackageError::Launcher)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(PackageError::Clock)?;
    loop {
        if let Some(status) = child.try_wait().map_err(PackageError::Launcher)? {
            return if status.success() {
                Ok(())
            } else {
                invalid_install("installed stable launcher health probe failed")
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().map_err(PackageError::Launcher)?;
            return invalid_install("installed stable launcher health probe timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn uninstall_through_installed_launcher(
    install_root: &Path,
    expected_versions: usize,
    timeout: Duration,
) -> Result<PackageUninstallOutcome, PackageError> {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let launcher = install_root
        .join("current/bin")
        .join(format!("rootlight{suffix}"));
    let status = Command::new(&launcher)
        .arg("update")
        .arg("uninstall")
        .arg("--root")
        .arg(install_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(PackageError::Launcher)?;
    if !status.success() {
        return invalid_install("installed launcher uninstall command failed");
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(PackageError::Clock)?;
    while ["state", "versions", "current"]
        .iter()
        .any(|name| install_root.join(name).exists())
    {
        if Instant::now() >= deadline {
            return invalid_install("installed launcher uninstall cleanup timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(PackageUninstallOutcome {
        user_data_preserved: true,
        removed_versions: expected_versions,
        deferred_cleanup: cfg!(windows),
    })
}

fn versions_in_manifest(
    status: &UpdateRuntimeStatus,
    baseline: &LifecyclePackageManifest,
    candidate: &LifecyclePackageManifest,
) -> usize {
    BTreeSet::from([
        status.active_version.as_str(),
        status.last_good_version.as_str(),
        baseline.version.as_str(),
        candidate.version.as_str(),
    ])
    .len()
}

struct RejectCandidateHealth;

impl CandidateHealthCheck for RejectCandidateHealth {
    fn check(
        &mut self,
        _candidate_version_root: &Path,
        _catalog_state_root: &Path,
        _timeout: Duration,
    ) -> Result<(), CandidateHealthError> {
        Err(CandidateHealthError)
    }
}

fn read_regular_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, PackageError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| PackageError::InputIo {
        path: path.to_path_buf(),
        error,
    })?;
    if is_link_or_reparse(&metadata) || !metadata.is_file() {
        return Err(PackageError::InvalidInput {
            path: path.to_path_buf(),
            detail: "input must be a regular non-link file".to_owned(),
        });
    }
    if metadata.len() > maximum {
        return Err(PackageError::InputTooLarge {
            path: path.to_path_buf(),
            maximum,
        });
    }
    let file = File::open(path).map_err(|error| PackageError::InputIo {
        path: path.to_path_buf(),
        error,
    })?;
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| PackageError::InputIo {
            path: path.to_path_buf(),
            error,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err(PackageError::InputTooLarge {
            path: path.to_path_buf(),
            maximum,
        });
    }
    Ok(bytes)
}

#[cfg(windows)]
fn is_link_or_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn validate_relative_path(value: &str) -> Result<(), PackageError> {
    if value.is_empty()
        || value.len() > 240
        || value.contains('\\')
        || value.contains(':')
        || value.contains("//")
    {
        return invalid_spec(format!("invalid relative path {value:?}"));
    }
    let path = Path::new(value);
    for component in path.components() {
        let Component::Normal(component) = component else {
            return invalid_spec(format!("invalid relative path {value:?}"));
        };
        let component = component.to_str().ok_or_else(|| {
            PackageError::InvalidSpec(format!("relative path is not UTF-8: {value:?}"))
        })?;
        let normalized = component.to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            ".aws"
                | ".azure"
                | ".git"
                | ".gnupg"
                | ".kube"
                | ".ssh"
                | "credentials"
                | "projects"
                | "repositories"
                | "secrets"
                | "workspace"
        ) {
            return invalid_spec(format!("relative path enters a protected area: {value:?}"));
        }
    }
    Ok(())
}

fn validate_resource_id(value: &str) -> Result<(), PackageError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return invalid_spec(format!("invalid resource identifier {value:?}"));
    }
    Ok(())
}

fn validate_source_revision(value: &str) -> Result<(), PackageError> {
    if !is_canonical_source_revision(value) {
        return Err(PackageError::InvalidSourceRevision);
    }
    Ok(())
}

fn is_canonical_source_revision(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid_spec<T>(detail: impl Into<String>) -> Result<T, PackageError> {
    Err(PackageError::InvalidSpec(detail.into()))
}

fn invalid_install<T>(detail: impl Into<String>) -> Result<T, PackageError> {
    Err(PackageError::InvalidInstall(detail.into()))
}

fn sha256(bytes: &[u8]) -> String {
    rootlight_encoding::HEXLOWER.encode(&Sha256::digest(bytes))
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageSpec {
    schema: String,
    autostart_default: String,
    user_data_policy: String,
    ownership_manifest: String,
    active_version_file: String,
    launcher_binary: String,
    mcp_launcher_binary: String,
    versions_directory: String,
    launcher_directory: String,
    update_lock_file: String,
    update_transaction_file: String,
    retained_versions: u8,
    maximum_binary_bytes: u64,
    binaries: Vec<BinarySpec>,
    asset_trees: Vec<AssetTreeSpec>,
    generated_notices: Vec<GeneratedNoticeSpec>,
    platforms: Vec<PlatformSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BinarySpec {
    name: String,
    unix_mode: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetTreeSpec {
    name: String,
    destination: String,
    manifest: String,
    maximum_files: usize,
    maximum_total_bytes: u64,
    maximum_file_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratedNoticeSpec {
    name: String,
    destination: String,
    maximum_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformSpec {
    target: String,
    executable_suffix: String,
    autostart_kind: String,
    autostart_resource: String,
    autostart_source: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAssetManifest {
    schema_version: u32,
    assets: Vec<WebAssetRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAssetRecord {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug)]
struct ArchiveEntry {
    path: String,
    kind: &'static str,
    mode: u32,
    bytes: Vec<u8>,
    sha256: String,
}

impl ArchiveEntry {
    fn new(
        path: String,
        kind: &'static str,
        mode: u32,
        bytes: Vec<u8>,
    ) -> Result<Self, PackageError> {
        validate_relative_path(&path)?;
        let sha256 = sha256(&bytes);
        Ok(Self {
            path,
            kind,
            mode,
            bytes,
            sha256,
        })
    }

    fn manifest(&self) -> ArchiveManifestEntry<'_> {
        ArchiveManifestEntry {
            path: &self.path,
            kind: self.kind,
            bytes: self.bytes.len(),
            sha256: &self.sha256,
            unix_mode: self.mode,
        }
    }
}

#[derive(Debug, Serialize)]
struct ArchiveManifest<'a> {
    schema: &'static str,
    target: &'a str,
    version: &'a str,
    source_revision: &'a str,
    autostart_default: &'a str,
    autostart_kind: &'a str,
    autostart_resource: &'a str,
    user_data_policy: &'a str,
    ownership_manifest: &'a str,
    active_version_file: &'a str,
    launcher_binary: &'a str,
    mcp_launcher_binary: &'a str,
    versions_directory: &'a str,
    launcher_directory: &'a str,
    update_lock_file: &'a str,
    update_transaction_file: &'a str,
    retained_versions: u8,
    entries: Vec<ArchiveManifestEntry<'a>>,
}

#[derive(Debug, Serialize)]
struct ArchiveManifestEntry<'a> {
    path: &'a str,
    kind: &'static str,
    bytes: usize,
    sha256: &'a str,
    unix_mode: u32,
}

#[derive(Debug)]
struct BuildOutcome {
    archive: PathBuf,
    bytes: usize,
    sha256: String,
    blake3: String,
}

#[derive(Debug, Deserialize)]
struct LifecyclePackageManifest {
    schema: String,
    target: String,
    version: String,
    source_revision: String,
    entries: Vec<LifecyclePackageManifestEntry>,
}

#[derive(Debug, Deserialize)]
struct LifecyclePackageManifestEntry {
    path: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct PackageLifecycleReport {
    schema: &'static str,
    source_revision: String,
    candidate_target: String,
    candidate_version: String,
    baseline_version: String,
    candidate_archive: String,
    candidate_sha256: String,
    baseline_archive: String,
    baseline_sha256: String,
    bootstrap_owned_files: usize,
    committed_active_version: String,
    committed_last_good_version: String,
    rollback_active_version: String,
    uninstall_removed_versions: usize,
    web_payload_owned: bool,
    web_payload_version_bound: bool,
    web_payload_rollback_observed: bool,
    web_payload_uninstall_observed: bool,
    installed_release: installed::InstalledReleaseEvidence,
    installed_command_uninstall_observed: bool,
    launcher_probe_observed: bool,
    candidate_health_observed: bool,
    failed_health_rollback_observed: bool,
    clean_recovery_observed: bool,
    user_data_preserved: bool,
    unowned_data_preserved: bool,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PackageError {
    #[error("failed to determine or create a working directory")]
    WorkingDir(#[source] std::io::Error),
    #[error("package input {path} could not be read")]
    InputIo {
        path: PathBuf,
        #[source]
        error: std::io::Error,
    },
    #[error("package input {path} is invalid: {detail}")]
    InvalidInput { path: PathBuf, detail: String },
    #[error("package input {path} exceeds {maximum} bytes")]
    InputTooLarge { path: PathBuf, maximum: u64 },
    #[error("package input {path} is not UTF-8")]
    InvalidUtf8 {
        path: PathBuf,
        #[source]
        error: std::str::Utf8Error,
    },
    #[error("package specification is not valid TOML")]
    ParseSpec(#[source] toml::de::Error),
    #[error("package specification is invalid: {0}")]
    InvalidSpec(String),
    #[error("package archive manifest is invalid JSON")]
    ParseArchiveManifest(#[source] serde_json::Error),
    #[error("package install state is invalid: {0}")]
    InvalidInstall(String),
    #[error("unsupported package target {0}")]
    UnsupportedTarget(String),
    #[error("invalid package version: {0}")]
    InvalidVersion(String),
    #[error("source revision must be a canonical 40- or 64-character lowercase hex digest")]
    InvalidSourceRevision,
    #[error("required argument {0} is missing")]
    MissingRequiredFlag(&'static str),
    #[error("argument {0} requires a value")]
    MissingFlagValue(String),
    #[error("argument {0} was provided more than once")]
    DuplicateFlag(&'static str),
    #[error("unexpected argument: {0}")]
    UnexpectedArgument(String),
    #[error("package manifest serialization failed")]
    SerializeManifest(#[source] serde_json::Error),
    #[error("package manifest exceeds its size limit")]
    ManifestTooLarge,
    #[error("package ZIP encoding failed")]
    Zip(#[source] zip::result::ZipError),
    #[error("package ZIP write failed")]
    WriteArchive(#[source] std::io::Error),
    #[error("package lifecycle update metadata is invalid")]
    UpdateMetadata(#[source] rootlight_client::UpdateError),
    #[error(transparent)]
    FilesystemUpdate(#[from] rootlight_client::FilesystemUpdateError),
    #[error("package lifecycle secure randomness is unavailable")]
    RandomUnavailable,
    #[error("package lifecycle clock is unavailable")]
    Clock,
    #[error("installed package launcher failed")]
    Launcher(#[source] std::io::Error),
    #[error("installed package process check failed during {operation}")]
    InstalledProcess {
        operation: &'static str,
        #[source]
        source: rootlight_sandbox::ProcessError,
    },
    #[error("installed package IO check failed during {operation}")]
    InstalledIo {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("installed package runtime check failed during {operation}")]
    InstalledRuntime {
        operation: &'static str,
        #[source]
        source: rootlight_runtime::RuntimeError,
    },
    #[error("installed stable-launcher MCP vertical check failed")]
    InstalledMcpVertical(#[source] crate::mcp_vertical::VerticalError),
    #[error("installed package client check failed during {operation}")]
    InstalledClient {
        operation: &'static str,
        #[source]
        source: rootlight_client::ClientError,
    },
    #[error("immutable package output already exists: {0}")]
    OutputExists(PathBuf),
    #[error("{algorithm} checksum sidecar does not match package archive: {path}")]
    ChecksumMismatch {
        algorithm: &'static str,
        path: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use zip::ZipArchive;

    use super::*;

    #[test]
    fn candidate_health_failure_receipt_survives_cleanup_without_private_inputs() {
        let evidence = tempdir().expect("evidence directory exists");
        let output = evidence.path().join("package.lifecycle.json");
        let receipt = output.with_extension("failure.json");
        {
            let candidate = tempdir().expect("temporary candidate exists");
            let root = candidate.path().join("private-candidate-path-and-token");
            let mut health = ProcessCandidateHealthCheck::observed();
            let error = health
                .check(&root, candidate.path(), Duration::from_secs(30))
                .expect_err("missing payload fails");
            let result = finish_candidate_update(
                Err(FilesystemUpdateError::Health(error)),
                health.failure(),
                &output,
            );
            assert!(matches!(
                result,
                Err(PackageError::FilesystemUpdate(
                    FilesystemUpdateError::Health(CandidateHealthError)
                )),
            ));
            assert!(receipt.is_file());
            assert!(!output.exists());
        }
        let bytes = fs::read(&receipt).expect("failure receipt survives candidate cleanup");
        assert!(bytes.len() <= 1024);
        assert!(!String::from_utf8_lossy(&bytes).contains("private-candidate"));
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("receipt is JSON");
        assert_eq!(value["schema"], "rootlight.candidate-health-failure/1");
        assert_eq!(value["diagnostic"]["phase"], "payload_validation");
        assert_eq!(value["diagnostic"]["reason"], "invalid_payload");
        assert_eq!(value["diagnostic"]["timeout_ms"], 30_000);
        assert!(value["diagnostic"]["elapsed_ms"].is_u64());
        assert_eq!(value.as_object().unwrap().len(), 2);
        assert_eq!(value["diagnostic"].as_object().unwrap().len(), 4);
    }

    #[test]
    fn candidate_health_receipt_never_overwrites_or_replaces_the_original_failure() {
        let evidence = tempdir().expect("evidence directory exists");
        let output = evidence.path().join("package.lifecycle.json");
        let receipt = output.with_extension("failure.json");
        fs::write(&receipt, b"prior immutable evidence").expect("prior receipt writes");
        let mut health = ProcessCandidateHealthCheck::observed();
        let error = health
            .check(evidence.path(), evidence.path(), Duration::from_secs(30))
            .expect_err("missing payload fails");
        assert!(matches!(
            finish_candidate_update(
                Err(FilesystemUpdateError::Health(error)),
                health.failure(),
                &output,
            ),
            Err(PackageError::FilesystemUpdate(
                FilesystemUpdateError::Health(CandidateHealthError)
            )),
        ));
        assert_eq!(fs::read(&receipt).unwrap(), b"prior immutable evidence");
    }

    #[test]
    fn checked_spec_covers_every_required_platform() {
        let workspace = workspace_root().expect("workspace root");
        let spec = load_spec(&workspace).expect("spec parses");

        validate_spec(&workspace, &spec).expect("spec validates");
        assert_eq!(
            spec.platforms
                .iter()
                .map(|platform| platform.target.as_str())
                .collect::<Vec<_>>(),
            EXPECTED_TARGETS
        );
    }

    #[test]
    fn package_source_revision_requires_a_canonical_sha_digest() {
        for revision in [
            "0123456789abcdef0123456789abcdef01234567",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            validate_source_revision(revision).expect("canonical revision passes");
        }
        for revision in [
            "",
            "0123456789abcdef0123456789abcdef0123456",
            "0123456789abcdef0123456789abcdef0123456A",
            "0123456789abcdef0123456789abcdef0123456g",
        ] {
            assert!(matches!(
                validate_source_revision(revision),
                Err(PackageError::InvalidSourceRevision)
            ));
        }
    }

    #[test]
    fn relative_paths_reject_escape_and_sensitive_areas() {
        for invalid in [
            "../escape",
            "/absolute",
            "bin\\rootlight",
            "versions/.ssh/key",
            "versions/repositories/source",
            "C:/rootlight",
        ] {
            assert!(validate_relative_path(invalid).is_err(), "{invalid}");
        }
        validate_relative_path("versions/1.0.0/bin/rootlight").expect("owned path is accepted");
    }

    #[test]
    fn coq_distribution_preserves_license_declarations_and_reference_provenance() {
        let workspace = workspace_root().expect("workspace root");
        for (filename, source, expected_sha256) in [
            (
                "tree-sitter-rocq-0.2.0-LICENSE-DECLARATIONS.json",
                "upstream/license-declarations.json",
                "c820cf5ea9a442518dd554464086e9b733948518c9de4b6b9deb2168fb8ab57e",
            ),
            (
                "tree-sitter-rocq-0.2.0-MIT-REFERENCE.txt",
                "LICENSE-MIT-REFERENCE.txt",
                "32303ab887b8c90b6e6fe49e2f031ca01b23b5190e236447d94e1944684dc769",
            ),
            (
                "tree-sitter-rocq-0.2.0-SPDX-MIT-REFERENCE.json",
                "upstream/spdx-MIT-reference.json",
                "0c2b3c87a154a4aaac6bc6a735dd454dc29d9a78c23a85deedb080e0c65de1f8",
            ),
            (
                "tree-sitter-rocq-0.2.0-SOURCE-ORIGIN.json",
                "upstream/source-origin.json",
                "1ef5cf1b397847172bd76a974f5eae61e8a65f51318b02863718a72a9f500ca0",
            ),
            (
                "tree-sitter-rocq-0.2.0-LOCAL-SOURCE.md",
                "LOCAL-SOURCE.md",
                "6c58602ae2c7c8a0bab1a32ca1317c46d5ebcdf6d006d1479b5d737607205634",
            ),
        ] {
            assert!(DISTRIBUTION_LICENSES.contains(&filename));
            let path = distribution_license_path(&workspace, filename);
            assert_eq!(
                path,
                workspace
                    .join("third_party/tree-sitter-rocq-0.2.0")
                    .join(source)
            );
            let bytes = read_regular_bounded(&path, MAX_THIRD_PARTY_LICENSE_BYTES).unwrap();
            assert_eq!(sha256(&bytes), expected_sha256);
        }
        let origin: serde_json::Value = serde_json::from_slice(
            &fs::read(distribution_license_path(
                &workspace,
                "tree-sitter-rocq-0.2.0-SOURCE-ORIGIN.json",
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(origin["authored_full_license_notice_present"], false);
        assert_eq!(
            origin["external_license_reference"]["upstream_authored_notice"],
            false
        );
        assert_eq!(
            origin["external_license_reference"]["copyright_placeholders_filled"],
            false
        );
    }

    #[test]
    fn local_grammar_distribution_notices_match_retained_sources() {
        let workspace = workspace_root().expect("workspace root");
        for (filename, source, expected_bytes, expected_sha256) in [
            (
                "tree-sitter-hack-0.0.4-LICENSE",
                "third_party/tree-sitter-hack-0.0.4/LICENSE",
                1086,
                "d88e9715fa7c7370af0edbae53428cb62a3a597229eebb45fc73b0b8f567d390",
            ),
            (
                "tree-sitter-hack-0.0.4-LICENSE.TREE-SITTER",
                "third_party/tree-sitter-hack-0.0.4/LICENSE.TREE-SITTER",
                1080,
                "c5cfb43042b6b72045f4ba997834d0a7786d2793d91680868b5815b39f14fc78",
            ),
            (
                "tree-sitter-actionscript-0.1.0-LICENSE",
                "third_party/tree-sitter-actionscript-0.1.0/LICENSE",
                1076,
                "090444ac497bb84079e3a01df1db48514d1895d665c8da2e590add52925b4b50",
            ),
            (
                "tree-sitter-actionscript-0.1.0-LICENSE.RILERAN",
                "third_party/tree-sitter-actionscript-0.1.0/LICENSE.RILERAN",
                1064,
                "7573c99896a160d70c36eebcda87a4a7348fe35ba024e873819b671d94c521ee",
            ),
            (
                "tree-sitter-actionscript-0.1.0-LICENSE.JAVASCRIPT",
                "third_party/tree-sitter-actionscript-0.1.0/LICENSE.JAVASCRIPT",
                1080,
                "2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1",
            ),
            (
                "tree-sitter-actionscript-0.1.0-LICENSE.TREE-SITTER",
                "third_party/tree-sitter-actionscript-0.1.0/LICENSE.TREE-SITTER",
                1080,
                "c5cfb43042b6b72045f4ba997834d0a7786d2793d91680868b5815b39f14fc78",
            ),
            (
                "tree-sitter-ron-0.2.0-LICENSE-MIT",
                "third_party/tree-sitter-ron-0.2.0/LICENSE-MIT",
                1140,
                "c6137844f3f63aa4522dfc1cde8dff4f3314ed594ea954a73e3073dcc9d33b11",
            ),
            (
                "tree-sitter-ron-0.2.0-LICENSE-APACHE",
                "third_party/tree-sitter-ron-0.2.0/LICENSE-APACHE",
                9723,
                "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a",
            ),
            (
                "tree-sitter-wesl-0.1.0-COPYRIGHT",
                "third_party/tree-sitter-wesl-0.1.0/COPYRIGHT",
                599,
                "ccef2f8fb35b3f36bc94b4084a188f7a20243c6eb6f94f48be9767115cbb763d",
            ),
            (
                "tree-sitter-wesl-0.1.0-LICENSE-MIT",
                "third_party/tree-sitter-wesl-0.1.0/LICENSE-MIT",
                1036,
                "508a77d2e7b51d98adeed32648ad124b7b30241a8e70b2e72c99f92d8e5874d1",
            ),
            (
                "tree-sitter-wesl-0.1.0-LICENSE-APACHE",
                "third_party/tree-sitter-wesl-0.1.0/LICENSE-APACHE",
                10173,
                "a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9",
            ),
            (
                "tree-sitter-wesl-0.1.0-LICENSE-W3C.md",
                "third_party/tree-sitter-wesl-0.1.0/LICENSE-W3C.md",
                2175,
                "d2d7a9947e1ffe79ed0c71ad7ad1198ffb754b259f5792ad90c04ce2625fb995",
            ),
            (
                "tree-sitter-coffeescript-1.0.0-LICENSE",
                "third_party/tree-sitter-coffeescript-1.0.0/LICENSE",
                1081,
                "9b5fc74dde5f394732d0386eca2dd41c3aff4843c85d441260538633bcf7382f",
            ),
            (
                "tree-sitter-dockerfile-0.2.0-LICENSE",
                "third_party/tree-sitter-dockerfile-0.2.0/LICENSE",
                1080,
                "806b8fcd19c1cdf23e178eb25942acc844a38669e36b2c896c7baf5f8bcecbb4",
            ),
            (
                "tree-sitter-meson-1.0.0-LICENSE",
                "third_party/tree-sitter-meson-1.0.0/LICENSE",
                1040,
                "ecf206b1a27e8e4ea07f1e1529cb111b4be5ce8420bd27b8269981d9c0c389f8",
            ),
            (
                "tree-sitter-gdscript-6.1.0-LICENSE",
                "third_party/tree-sitter-gdscript-6.1.0/LICENSE",
                1080,
                "d724405ce238a22c0d35769c5a36b386ad5958192efe8bbb304fb2896254575f",
            ),
            (
                "tree-sitter-graphql-0.0.1-LICENSE",
                "third_party/tree-sitter-graphql-0.0.1/LICENSE",
                1064,
                "7bd2788c7154b102cf03eeb335faba32d897fb82f252b28663c16c76738aaba5",
            ),
            (
                "tree-sitter-elixir-0.3.5-LICENSE",
                "third_party/tree-sitter-elixir-0.3.5/LICENSE",
                10173,
                "a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9",
            ),
            (
                "tree-sitter-thrift-0.5.0-LICENSE",
                "third_party/tree-sitter-thrift-0.5.0/LICENSE",
                1147,
                "f0a0f84bedde3f160f9db0337715a534ca8f1fb5f19726d743dadfde44bb08c8",
            ),
            (
                "tree-sitter-proto-0.0.1-LICENSE",
                "third_party/tree-sitter-proto-0.0.1/LICENSE",
                1075,
                "8c04a7e702d454741b3fd014c51ca1912bdd6facc648d94c46cbcec4d8102610",
            ),
            (
                "tree-sitter-capnp-1.5.0-LICENSE",
                "third_party/tree-sitter-capnp-1.5.0/LICENSE",
                1101,
                "099c44248f8cf353123211318680e93465587c005a4b3730ce8cb5334de043d6",
            ),
            (
                "tree-sitter-v-0.0.6-LICENSE",
                "adapters/licenses/tree-sitter-v-0.0.6-LICENSE",
                1132,
                "abfabe98680cd5bef27c8ca64549b2f45df38f028509fe6f9eca7a52a5af72f6",
            ),
            (
                "tree-sitter-hcl-1.2.0-LICENSE",
                "adapters/licenses/tree-sitter-hcl-1.2.0-LICENSE",
                11357,
                "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
            ),
            (
                "tree-sitter-ada-0.9.1-LICENSE.txt",
                "adapters/licenses/tree-sitter-ada-0.9.1-LICENSE.txt",
                1071,
                "ad8425038de519f8c4e3e9339feebf99dfad8a6002dcf79227d91402780a32cc",
            ),
            (
                "tree-sitter-d-0.8.2-LICENSE.txt",
                "adapters/licenses/tree-sitter-d-0.8.2-LICENSE.txt",
                1040,
                "ecf206b1a27e8e4ea07f1e1529cb111b4be5ce8420bd27b8269981d9c0c389f8",
            ),
            (
                "tree-sitter-modelica-0.0.1-LICENSE",
                "adapters/licenses/tree-sitter-modelica-0.0.1-LICENSE",
                1078,
                "99c797f83ed253378889ac2552322bc44ebbd56b0f98be1143c42a6fbd34fa1c",
            ),
            (
                "tree-sitter-zig-1.1.2-LICENSE",
                "adapters/licenses/tree-sitter-zig-1.1.2-LICENSE",
                1101,
                "0eea8dc45e89deeb03c7799bbbc7b4688f365fb274562f4540ecfebdea82e727",
            ),
            (
                "tree-sitter-crystal-0.0.1-LICENSE",
                "adapters/licenses/tree-sitter-crystal-0.0.1-LICENSE",
                1072,
                "d1e5e5f807a9e842c16a0b392d7dcc5542f9ed9163533fa7d9798f7289fa8547",
            ),
            (
                "tree-sitter-cue-0.2.0-LICENSE",
                "adapters/licenses/tree-sitter-cue-0.2.0-LICENSE",
                1146,
                "b8f5cf03ad4cbe616b948981f8cff6795a3aa2cfe7d91600d6e0d2ce9951f0c9",
            ),
            (
                "tree-sitter-pony-0.0.3-LICENSE",
                "adapters/licenses/tree-sitter-pony-0.0.3-LICENSE",
                1139,
                "e8d649c1f03766310c675dc46e9733748ca1a9eedbc5196f3247196eddcbc31f",
            ),
            (
                "tree-sitter-fish-3.7.0-LICENSE",
                "adapters/licenses/tree-sitter-fish-3.7.0-LICENSE",
                1211,
                "6b0382b16279f26ff69014300541967a356a666eb0b91b422f6862f6b7dad17e",
            ),
            (
                "tree-sitter-nim-0.6.2-LICENSE",
                "adapters/licenses/tree-sitter-nim-0.6.2-LICENSE",
                24990,
                "7e1a0ca600111afe6cd7dfc50d8ff9e6851b0fe5fe3a35c703ebda61b047ae74",
            ),
            (
                "tree-sitter-clojure-0.0.8-COPYING",
                "adapters/licenses/tree-sitter-clojure-0.0.8-COPYING",
                7048,
                "a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499",
            ),
            (
                "tree-sitter-racket-0.25.0-LICENSE",
                "adapters/licenses/tree-sitter-racket-0.25.0-LICENSE",
                1062,
                "cc35bd4a973bf6067558e88b56d9a369e02c36e240b2b537aef8f751b7808fd7",
            ),
            (
                "tree-sitter-vhdl-2.0.3-LICENSE",
                "adapters/licenses/tree-sitter-vhdl-2.0.3-LICENSE",
                1077,
                "a9323218abe9aabd3429b76634470b40c3be012600e1f96bd16ca254724fa954",
            ),
            (
                "tree-sitter-systemverilog-0.4.1-LICENSE",
                "adapters/licenses/tree-sitter-systemverilog-0.4.1-LICENSE",
                1080,
                "f4ceaa91e73e623d6b30895a3b644e0e277754a81c8b28655b75d7a9113f1ac4",
            ),
            (
                "tree-sitter-eiffel-1.0.0-LICENSE",
                "adapters/licenses/tree-sitter-eiffel-1.0.0-LICENSE",
                1076,
                "8a138713a72dc117037c40c7b5a587649a7e96aa0dc4c4517fc947173348c0c7",
            ),
            (
                "tree-sitter-cmake-0.7.5-LICENSE",
                "adapters/licenses/tree-sitter-cmake-0.7.5-LICENSE",
                1073,
                "97334c0f9c0962b33cbe03223f584b8ed64c2d14419ce80cc2e945eb8d367d28",
            ),
            (
                "tree-sitter-julia-0.25.0-LICENSE",
                "adapters/licenses/tree-sitter-julia-0.25.0-LICENSE",
                1088,
                "74f800107f200f4e28da33e9c3f86230d37d8f4c0a4916f7111e800c395ee3a2",
            ),
            (
                "tree-sitter-ocaml-0.25.0-LICENSE",
                "third_party/tree-sitter-ocaml-0.25.0/LICENSE",
                1094,
                "f977a20805dd6e275f14bc090a5f8e638401dad4df366841c1060f12c75b74ae",
            ),
            (
                "tree-sitter-scheme-0.24.7-1-LICENSE",
                "third_party/tree-sitter-scheme-0.24.7-1/upstream/LICENSE",
                1062,
                "cc35bd4a973bf6067558e88b56d9a369e02c36e240b2b537aef8f751b7808fd7",
            ),
            (
                "tree-sitter-pascal-0.10.2-LICENSE",
                "third_party/tree-sitter-pascal-0.10.2/LICENSE",
                1070,
                "2e2fcc500eacb15b76c11fd2229aebf0a5b4c8ed476f068447c6dce778a17ac9",
            ),
            (
                "tree-sitter-sas-0.4.2-LICENSE",
                "third_party/tree-sitter-sas-0.4.2/LICENSE",
                1059,
                "67688037d5b69d8da2c2813785ec9496f4ef8e88c40ea0642538f30bfe568353",
            ),
        ] {
            assert!(DISTRIBUTION_LICENSES.contains(&filename));
            let path = distribution_license_path(&workspace, filename);
            assert_eq!(path, workspace.join(source));
            let bytes = read_regular_bounded(&path, MAX_THIRD_PARTY_LICENSE_BYTES)
                .expect("retained grammar notice");
            assert_eq!(bytes.len(), expected_bytes, "notice length {filename}");
            assert_eq!(sha256(&bytes), expected_sha256, "notice digest {filename}");
        }
    }

    #[test]
    fn package_archive_is_deterministic_and_manifest_bound() {
        let workspace = workspace_root().expect("workspace root");
        let spec = load_spec(&workspace).expect("spec parses");
        let platform = platform_for(&spec, "x86_64-unknown-linux-gnu").expect("platform exists");
        let sandbox = tempdir().expect("sandbox");
        let binaries = sandbox.path().join("bin");
        let web_assets = sandbox.path().join("web-assets");
        let web_notices = sandbox.path().join("web-notices.txt");
        let first_output = sandbox.path().join("first");
        let second_output = sandbox.path().join("second");
        fs::create_dir(&binaries).expect("binary directory");
        write_web_asset_fixture(&web_assets);
        fs::write(&web_notices, b"fixture third-party notices").expect("web notice fixture writes");
        for binary in &spec.binaries {
            fs::write(
                binaries.join(&binary.name),
                format!("fixture:{}", binary.name),
            )
            .expect("binary fixture");
        }
        fs::write(
            binaries.join(&spec.launcher_binary),
            format!("fixture:{}", spec.launcher_binary),
        )
        .expect("launcher fixture");
        fs::write(
            binaries.join(&spec.mcp_launcher_binary),
            format!("fixture:{}", spec.mcp_launcher_binary),
        )
        .expect("MCP launcher fixture");
        let version = Version::parse("1.2.3").expect("version");

        let first = build_archive(
            &workspace,
            &spec,
            ArchiveBuild {
                platform,
                version: &version,
                source_revision: "1111111111111111111111111111111111111111",
                bin_dir: &binaries,
                web_assets_dir: &web_assets,
                web_notices: &web_notices,
                typescript_compiler_dir: None,
                output_dir: &first_output,
            },
        )
        .expect("first package");
        let second = build_archive(
            &workspace,
            &spec,
            ArchiveBuild {
                platform,
                version: &version,
                source_revision: "1111111111111111111111111111111111111111",
                bin_dir: &binaries,
                web_assets_dir: &web_assets,
                web_notices: &web_notices,
                typescript_compiler_dir: None,
                output_dir: &second_output,
            },
        )
        .expect("second package");
        let first_bytes = fs::read(&first.archive).expect("first bytes");
        let second_bytes = fs::read(&second.archive).expect("second bytes");
        assert_eq!(first_bytes, second_bytes);
        assert_eq!(first.sha256, sha256(&first_bytes));
        assert_eq!(first.blake3, blake3_hex(&first_bytes));
        assert_eq!(
            fs::read_to_string(first_output.join(format!(
                "{}.sha256",
                first.archive.file_name().expect("archive filename").to_string_lossy()
            )))
            .expect("sha256 sidecar"),
            format!(
                "{}  {}\n",
                first.sha256,
                first
                    .archive
                    .file_name()
                    .expect("archive filename")
                    .to_string_lossy()
            )
        );
        assert_eq!(
            fs::read_to_string(first_output.join(format!(
                "{}.blake3",
                first.archive.file_name().expect("archive filename").to_string_lossy()
            )))
            .expect("blake3 sidecar"),
            format!(
                "{}  {}\n",
                first.blake3,
                first
                    .archive
                    .file_name()
                    .expect("archive filename")
                    .to_string_lossy()
            )
        );

        let mut archive = ZipArchive::new(Cursor::new(first_bytes)).expect("ZIP parses");
        let names = (0..archive.len())
            .map(|index| {
                let entry = archive.by_index(index).expect("entry");
                assert_eq!(entry.system(), System::Unix);
                entry.name().expect("entry name").into_owned()
            })
            .collect::<Vec<_>>();
        let launcher_mode = archive
            .by_name("launcher/rootlight-launcher")
            .expect("launcher exists")
            .unix_mode();
        assert_eq!(launcher_mode.map(|mode| mode & 0o777), Some(0o755));
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        let mut manifest = String::new();
        archive
            .by_name("package-manifest.json")
            .expect("manifest exists")
            .read_to_string(&mut manifest)
            .expect("manifest reads");
        assert!(manifest.contains("\"autostart_default\": \"disabled\""));
        assert!(manifest.contains("\"user_data_policy\": \"preserve\""));
        assert!(manifest.contains("\"mcp_launcher_binary\": \"launcher/rootlight-mcp-launcher\""));
        assert!(names.contains(&"launcher/rootlight-mcp-launcher".to_owned()));
        assert!(names.contains(&"bin/rootlight-web".to_owned()));
        assert!(names.contains(&"share/rootlight/web/asset-manifest.json".to_owned()));
        assert!(names.contains(&"share/rootlight/web/index.html".to_owned()));
        assert!(names.contains(&"share/rootlight/web/assets/app-a1b2c3d4.js".to_owned()));
        assert!(names.contains(&EXPECTED_WEB_NOTICE_DESTINATION.to_owned()));
        assert!(names.contains(&"NOTICE".to_owned()));
        let bundle = lifecycle_license_bundle(&first.archive).expect("lifecycle license bundle");
        let mut bundle = ZipArchive::new(Cursor::new(bundle)).expect("license ZIP parses");
        for filename in DISTRIBUTION_LICENSES {
            assert!(names.contains(&format!("licenses/{filename}")));
            let expected = fs::read(distribution_license_path(&workspace, filename)).unwrap();
            let mut packaged = Vec::new();
            archive
                .by_name(&format!("licenses/{filename}"))
                .unwrap()
                .read_to_end(&mut packaged)
                .unwrap();
            assert_eq!(packaged, expected, "archive notice {filename}");
            let mut lifecycle = Vec::new();
            bundle
                .by_name(&format!("licenses/{filename}"))
                .unwrap()
                .read_to_end(&mut lifecycle)
                .unwrap();
            assert_eq!(lifecycle, expected, "lifecycle notice {filename}");
        }
        verify(&VerifyOptions {
            archive: first.archive.clone(),
        })
        .expect("checksum sidecars verify");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a staged authentic compiler payload and a fresh evidence directory"]
    fn windows_compiler_package_installs_and_is_discoverable_without_a_process() {
        let workspace = workspace_root().expect("workspace root");
        let spec = load_spec(&workspace).expect("package spec");
        let platform = platform_for(&spec, typescript_package::TARGET).expect("windows platform");
        let compiler = PathBuf::from(
            std::env::var_os("ROOTLIGHT_TEST_TYPESCRIPT_PAYLOAD").expect("staged compiler"),
        );
        let output = PathBuf::from(
            std::env::var_os("ROOTLIGHT_TEST_TYPESCRIPT_ARCHIVES").expect("evidence output"),
        );
        let fixture = tempfile::tempdir_in(&output).expect("fixture directory");
        let binaries = fixture.path().join("bin");
        let assets = fixture.path().join("web");
        let notices = fixture.path().join("web-notices.txt");
        fs::create_dir(&binaries).expect("binary fixtures directory");
        write_web_asset_fixture(&assets);
        fs::write(&notices, b"fixture web notices").expect("web notice fixture");
        for name in spec
            .binaries
            .iter()
            .map(|binary| &binary.name)
            .chain([&spec.launcher_binary, &spec.mcp_launcher_binary])
        {
            fs::write(
                binaries.join(format!("{name}.exe")),
                format!("inert fixture {name}"),
            )
            .expect("inert binary fixture");
        }
        let version = Version::parse("1.2.3").expect("package version");
        let assemble = |destination: &Path, payload: Option<&Path>| {
            build_archive(
                &workspace,
                &spec,
                ArchiveBuild {
                    platform,
                    version: &version,
                    source_revision: "1111111111111111111111111111111111111111",
                    bin_dir: &binaries,
                    web_assets_dir: &assets,
                    web_notices: &notices,
                    typescript_compiler_dir: payload,
                    output_dir: destination,
                },
            )
        };
        let first = assemble(&output.join("first"), Some(&compiler)).expect("first native archive");
        let second =
            assemble(&output.join("second"), Some(&compiler)).expect("second native archive");
        assert_eq!(first.sha256, second.sha256);
        assert_eq!(
            fs::read(&first.archive).unwrap(),
            fs::read(&second.archive).unwrap()
        );
        let manifest = read_lifecycle_manifest(&first.archive).expect("embedded package manifest");
        let (_metadata, _inputs, policy) =
            signed_lifecycle_inputs(&first.archive, &manifest, &first.sha256)
                .expect("local test trust policy");
        let install = fixture.path().join("installation");
        let installed =
            install_package_with_policy(&install, &first.archive, &first.sha256, &policy)
                .expect("installer accepts exact compiler inventory");
        assert_eq!(installed.version, version.to_string());
        let executable = install.join("versions/1.2.3/bin/rootlight-daemon.exe");
        let members =
            typescript_package::discover(&executable).expect("installed compiler discovery");
        assert_eq!(members.len(), 77);
        let owned: serde_json::Value =
            serde_json::from_slice(&fs::read(install.join("state/install-manifest.json")).unwrap())
                .unwrap();
        for member in &members {
            let path = format!(
                "versions/1.2.3/{}/{}",
                typescript_package::DESTINATION,
                member.entry.path
            );
            assert!(
                owned["owned_paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|owned_path| owned_path.as_str() == Some(path.as_str()))
            );
        }
        let lib = install
            .join("versions/1.2.3")
            .join(typescript_package::DESTINATION);
        let provenance = lib.join("compiler-manifest.json");
        let original = fs::read(&provenance).unwrap();
        let mut changed = original.clone();
        let license = changed.iter().position(|byte| *byte == b'A').unwrap();
        changed[license] = b'B';
        fs::write(&provenance, changed).unwrap();
        assert!(matches!(
            typescript_package::discover(&executable),
            Err(typescript_package::PayloadError::Integrity)
        ));
        fs::write(&provenance, original).unwrap();
        let wrong_path = lib.join("compiler/lib/lib.wrong.d.ts");
        fs::rename(lib.join("compiler/lib/lib.es5.d.ts"), &wrong_path).unwrap();
        assert!(matches!(
            typescript_package::discover(&executable),
            Err(typescript_package::PayloadError::Integrity)
        ));
        assert!(matches!(
            typescript_package::discover(&install.join("current/bin/rootlight-daemon.exe")),
            Err(typescript_package::PayloadError::Path)
        ));
        assert!(assemble(&output.join("rejected"), Some(&lib)).is_err());
        assert!(
            !output
                .join("rejected/rootlight-1.2.3-x86_64-pc-windows-msvc.zip")
                .exists()
        );
        assert!(assemble(&output.join("legacy"), None).is_ok());
    }

    #[test]
    fn web_asset_tree_rejects_unlisted_and_tampered_files() {
        let workspace = workspace_root().expect("workspace root");
        let spec = load_spec(&workspace).expect("spec parses");
        let sandbox = tempdir().expect("sandbox");
        let assets = sandbox.path().join("assets");
        write_web_asset_fixture(&assets);
        fs::write(assets.join("assets/unlisted-a1b2c3d4.js"), b"foreign")
            .expect("unlisted fixture writes");
        assert!(collect_web_assets(&assets, &spec.asset_trees[0]).is_err());

        fs::remove_file(assets.join("assets/unlisted-a1b2c3d4.js"))
            .expect("unlisted fixture removes");
        fs::write(assets.join("index.html"), b"tampered").expect("tampered fixture writes");
        assert!(collect_web_assets(&assets, &spec.asset_trees[0]).is_err());
    }

    #[test]
    fn package_verification_rejects_a_tampered_sidecar() {
        let sandbox = tempdir().expect("sandbox");
        let archive = sandbox.path().join("rootlight-1.2.3-test.zip");
        fs::write(&archive, b"archive").expect("archive fixture");
        fs::write(
            sandbox.path().join("rootlight-1.2.3-test.zip.sha256"),
            format!("{}  rootlight-1.2.3-test.zip\n", sha256(b"other")),
        )
        .expect("sha256 sidecar");
        fs::write(
            sandbox.path().join("rootlight-1.2.3-test.zip.blake3"),
            format!("{}  rootlight-1.2.3-test.zip\n", blake3_hex(b"archive")),
        )
        .expect("blake3 sidecar");

        let error = verify(&VerifyOptions { archive })
            .expect_err("tampered sha256 sidecar must be rejected");
        assert!(matches!(
            error,
            PackageError::ChecksumMismatch {
                algorithm: "sha256",
                ..
            }
        ));
    }

    #[test]
    fn options_reject_duplicates_and_missing_values() {
        let mut duplicate = [
            "--target",
            "x86_64-unknown-linux-gnu",
            "--target",
            "x86_64-unknown-linux-gnu",
        ]
        .into_iter()
        .map(str::to_owned);
        assert!(BuildOptions::parse(&mut duplicate).is_err());

        let mut missing = ["--target"].into_iter().map(str::to_owned);
        assert!(SmokeOptions::parse(&mut missing).is_err());

        let mut trailing = ["--archive", "package.zip", "unexpected"]
            .into_iter()
            .map(str::to_owned);
        assert!(VerifyOptions::parse(&mut trailing).is_err());
    }

    fn write_web_asset_fixture(root: &Path) {
        let index =
            b"<!doctype html><html><script src=\"/assets/app-a1b2c3d4.js\"></script></html>";
        let script = b"export {};";
        fs::create_dir_all(root.join("assets")).expect("asset fixture directory");
        fs::write(root.join("index.html"), index).expect("index fixture writes");
        fs::write(root.join("assets/app-a1b2c3d4.js"), script).expect("script fixture writes");
        let manifest = serde_json::json!({
            "schema_version": WEB_ASSET_MANIFEST_SCHEMA,
            "assets": [
                {
                    "path": "assets/app-a1b2c3d4.js",
                    "bytes": script.len(),
                    "sha256": sha256(script)
                },
                {
                    "path": "index.html",
                    "bytes": index.len(),
                    "sha256": sha256(index)
                }
            ]
        });
        fs::write(
            root.join(EXPECTED_WEB_ASSET_MANIFEST),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&manifest).expect("manifest serializes")
            ),
        )
        .expect("asset manifest writes");
    }
}

#[cfg(test)]
mod cuda_license_tests {
    use super::*;

    #[test]
    fn cuda_distribution_keeps_each_original_generation_license() {
        let root = workspace_root().unwrap();
        for (name, original, expected) in [
            (
                "tree-sitter-cuda-0.21.2-LICENSE",
                "LICENSE",
                "f44d7107a33801260dc82624c91a71ebf5918b4038a0fb0e3ef60e2dd9ba1999",
            ),
            (
                "tree-sitter-cuda-0.21.2-Cpp-generation-LICENSE",
                "upstream-dependencies/cpp-generation/LICENSE",
                "2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1",
            ),
            (
                "tree-sitter-cuda-0.21.2-Cpp-gitlink-LICENSE",
                "upstream-dependencies/cpp-gitlink/LICENSE",
                "2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1",
            ),
            (
                "tree-sitter-cuda-0.21.2-C-generation-LICENSE",
                "upstream-dependencies/c-generation/LICENSE",
                "2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1",
            ),
        ] {
            assert!(DISTRIBUTION_LICENSES.contains(&name));
            let bytes = fs::read(distribution_license_path(&root, name)).unwrap();
            assert_eq!(
                bytes,
                fs::read(
                    root.join("third_party/tree-sitter-cuda-0.21.2")
                        .join(original)
                )
                .unwrap()
            );
            assert_eq!(sha256(&bytes), expected);
        }
    }
}
