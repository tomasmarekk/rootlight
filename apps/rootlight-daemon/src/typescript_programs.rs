//! Loads explicit per-repository compiler authorization from private host policy.
//! Pinned templates remain source-empty; execution and tool authentication use
//! the existing isolated provider and retain compiler-only authority.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io::Read as _,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rootlight_adapter_host::{
    AdapterExecutableDigest, AdapterSandboxLimits, AdapterToolBundle, AdapterToolMember,
    AdapterToolMemberRole, IsolatedTypeScriptProgram, IsolatedTypeScriptProgramProvider,
    TypeScriptProgramExecutionError, VueCompilerAuthority,
    typescript_program::{TypeScriptProgramCaptureResponse, TypeScriptProgramRequest},
};
use rootlight_ids::{ContentHash, GenerationId, RepositoryId};
use rootlight_runtime::{RuntimePaths, typescript_package};
use rootlight_service::{
    Cancellation, FirstSliceTypeScriptProgramError, FirstSliceTypeScriptProgramProvider,
    GenerationBoundSnapshot,
};
use serde::Deserialize;

const POLICY_FILE: &str = "typescript-programs.json";
const POLICY_SCHEMA: &str = "rootlight.typescript_program_policy/1";
const POLICY_BYTES: u64 = 256 * 1024;
const MAX_BINDINGS: usize = 16;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMORY_BYTES: usize = 1024 * 1024 * 1024;
const MAX_CPU_MS: u64 = 300_000;
const MAX_WALL_MS: u64 = 300_000;

/// One fully validated host-authorized selection, ready for root-bound registration.
pub(crate) struct Binding {
    /// Exact canonical repository root; authorization does not cover descendants.
    pub(crate) root: PathBuf,
    /// Immutable isolated compiler policy, without repository sources or build authority.
    pub(crate) provider: Arc<dyn FirstSliceTypeScriptProgramProvider>,
}

/// Source-free failures loading host compiler authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PolicyError {
    #[error("typescript compiler host policy could not be read securely")]
    Read,
    #[error("invalid typescript compiler host policy schema")]
    Schema,
    #[error("typescript compiler host policy exceeds its resource limits")]
    Limit,
    #[error("invalid typescript compiler host policy path")]
    Path,
    #[error("typescript compiler host policy input integrity mismatch")]
    Integrity,
    #[error("invalid typescript compiler host tool bundle")]
    Tools,
    #[error("invalid typescript compiler host request template")]
    Template,
    #[error("typescript compiler host policy loading cancelled")]
    Cancelled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    bindings: Vec<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    root: PathBuf,
    tool_manifest: PinnedInput,
    request_template: PinnedInput,
    #[serde(default, deserialize_with = "deserialize_vue_compiler_authority")]
    vue_compiler_authority: Option<VueCompilerAuthority>,
}

fn deserialize_vue_compiler_authority<'de, D>(
    deserializer: D,
) -> Result<Option<VueCompilerAuthority>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    VueCompilerAuthority::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedInput {
    path: PathBuf,
    bytes: u64,
    blake3: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolManifest {
    schema: String,
    members: Vec<ToolMember>,
    #[serde(default)]
    compiler_from_package: bool,
    memory_bytes: usize,
    cpu_ms: u64,
    wall_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolMember {
    role: String,
    name: String,
    source: PathBuf,
    bytes: u64,
    blake3: String,
}

/// Loads every selection before callers register any provider or restore workers.
///
/// Only the fixed account-private policy grants execution authorization. Its
/// pinned external inputs supply integrity, never additional permission. Missing
/// policy returns no selections; a malformed present policy fails as a whole.
/// No process is launched and no repository configuration is discovered.
///
/// # Errors
/// Returns a source-free security, schema, bounds, integrity, tool, template or
/// cancellation error; raw paths, JSON and child diagnostics are never attached.
pub(crate) fn load(
    paths: &RuntimePaths,
    cancellation: &Cancellation,
) -> Result<Vec<Binding>, PolicyError> {
    check_cancelled(cancellation)?;
    let raw = paths
        .read_user_config_file(OsStr::new(POLICY_FILE), POLICY_BYTES)
        .map_err(|_| error_unless_cancelled(cancellation, PolicyError::Read))?;
    check_cancelled(cancellation)?;
    match raw {
        Some(raw) => load_bytes(&raw, cancellation),
        None => Ok(Vec::new()),
    }
}

fn load_bytes(raw: &[u8], cancellation: &Cancellation) -> Result<Vec<Binding>, PolicyError> {
    let executable = std::env::current_exe().ok();
    load_bytes_at(raw, cancellation, executable.as_deref())
}

fn load_bytes_at(
    raw: &[u8],
    cancellation: &Cancellation,
    executable: Option<&Path>,
) -> Result<Vec<Binding>, PolicyError> {
    check_cancelled(cancellation)?;
    if u64::try_from(raw.len()).map_err(|_| PolicyError::Limit)? > POLICY_BYTES {
        return Err(PolicyError::Limit);
    }
    let policy: Policy = serde_json::from_slice(raw).map_err(|_| PolicyError::Schema)?;
    if policy.schema != POLICY_SCHEMA {
        return Err(PolicyError::Schema);
    }
    if policy.bindings.len() > MAX_BINDINGS {
        return Err(PolicyError::Limit);
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for binding in &policy.bindings {
        check_cancelled(cancellation)?;
        validate_absolute(&binding.root)?;
        let root = binding.root.canonicalize().map_err(|_| PolicyError::Path)?;
        if !root.is_dir() || roots.iter().any(|existing| same_path(existing, &root)) {
            return Err(PolicyError::Path);
        }
        roots.push(root);
    }
    // Charge the complete set before reading inputs, including repeated pins.
    // Otherwise many individually valid templates could exceed daemon startup memory.
    let mut total = 0_u64;
    for binding in &policy.bindings {
        for (pin, limit) in [
            (&binding.tool_manifest, MAX_MANIFEST_BYTES),
            (&binding.request_template, MAX_INPUT_BYTES),
        ] {
            if pin.bytes == 0 || pin.bytes > limit {
                return Err(PolicyError::Limit);
            }
            digest(&pin.blake3)?;
            total = total
                .checked_add(pin.bytes)
                .filter(|total| *total <= MAX_INPUT_BYTES)
                .ok_or(PolicyError::Limit)?;
        }
    }
    let mut bindings = Vec::new();
    for (selection, root) in policy.bindings.into_iter().zip(roots.iter()) {
        check_cancelled(cancellation)?;
        let raw = read_pinned(&selection.tool_manifest, &roots, cancellation)?;
        let mut manifest: ToolManifest =
            serde_json::from_slice(&raw).map_err(|_| PolicyError::Schema)?;
        drop(raw);
        validate_resources(&manifest)?;
        if manifest.compiler_from_package {
            add_package_compiler(&mut manifest.members, executable, cancellation)?;
        }
        let bundle = tool_bundle(manifest.members, &roots, cancellation)?;
        let raw = read_pinned(&selection.request_template, &roots, cancellation)?;
        let template: TypeScriptProgramRequest =
            serde_json::from_slice(&raw).map_err(|_| PolicyError::Template)?;
        drop(raw);
        let limits = AdapterSandboxLimits::new(
            manifest.memory_bytes,
            Duration::from_millis(manifest.cpu_ms),
        )
        .map_err(|_| PolicyError::Limit)?;
        let isolated = IsolatedTypeScriptProgramProvider::new_with_vue_compiler_authority(
            bundle,
            template,
            limits,
            Duration::from_millis(manifest.wall_ms),
            selection.vue_compiler_authority,
            cancellation,
        )
        .map_err(|_| error_unless_cancelled(cancellation, PolicyError::Template))?;
        bindings.push(Binding {
            root: root.clone(),
            provider: Arc::new(Provider { isolated }),
        });
    }
    check_cancelled(cancellation)?;
    Ok(bindings)
}

fn add_package_compiler(
    members: &mut Vec<ToolMember>,
    executable: Option<&Path>,
    cancellation: &Cancellation,
) -> Result<(), PolicyError> {
    check_cancelled(cancellation)?;
    if !cfg!(all(windows, target_arch = "x86_64", target_env = "msvc"))
        || members
            .iter()
            .any(|member| !matches!(member.role.as_str(), "node_executable" | "driver"))
    {
        return Err(PolicyError::Tools);
    }
    let packaged = typescript_package::discover(executable.ok_or(PolicyError::Tools)?)
        .map_err(|_| error_unless_cancelled(cancellation, PolicyError::Tools))?;
    for member in packaged {
        check_cancelled(cancellation)?;
        let role = match member.entry.role {
            typescript_package::Role::Compiler => "compiler",
            typescript_package::Role::Declaration => "declaration",
            typescript_package::Role::Notice | typescript_package::Role::Manifest => continue,
        };
        members.push(ToolMember {
            role: role.to_owned(),
            name: member.entry.path,
            source: member.source,
            bytes: member.entry.bytes,
            blake3: blake3::hash(&member.bytes).to_hex().to_string(),
        });
    }
    Ok(())
}

fn check_cancelled(cancellation: &Cancellation) -> Result<(), PolicyError> {
    cancellation.check().map_err(|_| PolicyError::Cancelled)
}

fn error_unless_cancelled(cancellation: &Cancellation, error: PolicyError) -> PolicyError {
    if cancellation.check().is_err() {
        PolicyError::Cancelled
    } else {
        error
    }
}

fn validate_absolute(path: &Path) -> Result<(), PolicyError> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().len() > 32_767
        || path.components().count() > 128
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(PolicyError::Path);
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(PolicyError::Path);
    }
    Ok(())
}

fn same_component(left: &OsStr, right: &OsStr) -> bool {
    #[cfg(windows)]
    {
        left.as_encoded_bytes()
            .eq_ignore_ascii_case(right.as_encoded_bytes())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    left.components().count() == right.components().count()
        && left
            .components()
            .zip(right.components())
            .all(|(a, b)| same_component(a.as_os_str(), b.as_os_str()))
}

fn inside(path: &Path, root: &Path) -> bool {
    path.components().count() >= root.components().count()
        && root
            .components()
            .zip(path.components())
            .all(|(a, b)| same_component(a.as_os_str(), b.as_os_str()))
}

fn external_file(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, PolicyError> {
    validate_absolute(path)?;
    let canonical = path.canonicalize().map_err(|_| PolicyError::Path)?;
    if roots.iter().any(|root| inside(&canonical, root))
        || !fs::metadata(&canonical)
            .map_err(|_| PolicyError::Read)?
            .is_file()
    {
        return Err(PolicyError::Path);
    }
    Ok(canonical)
}

fn digest(value: &str) -> Result<AdapterExecutableDigest, PolicyError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PolicyError::Integrity);
    }
    let hash = blake3::Hash::from_hex(value).map_err(|_| PolicyError::Integrity)?;
    Ok(AdapterExecutableDigest::from_bytes(*hash.as_bytes()))
}

fn read_pinned(
    pin: &PinnedInput,
    roots: &[PathBuf],
    cancellation: &Cancellation,
) -> Result<Vec<u8>, PolicyError> {
    check_cancelled(cancellation)?;
    if pin.bytes == 0 || pin.bytes > MAX_INPUT_BYTES {
        return Err(PolicyError::Limit);
    }
    let expected = digest(&pin.blake3)?;
    let path = external_file(&pin.path, roots)?;
    let file = File::open(path).map_err(|_| PolicyError::Read)?;
    let metadata = file.metadata().map_err(|_| PolicyError::Read)?;
    if !metadata.is_file() || metadata.len() != pin.bytes {
        return Err(PolicyError::Integrity);
    }
    let mut bounded = file.take(pin.bytes.checked_add(1).ok_or(PolicyError::Limit)?);
    let mut raw = Vec::new();
    raw.try_reserve_exact(usize::try_from(pin.bytes).map_err(|_| PolicyError::Limit)?)
        .map_err(|_| PolicyError::Limit)?;
    let mut hasher = blake3::Hasher::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        check_cancelled(cancellation)?;
        let count = bounded.read(&mut chunk).map_err(|_| PolicyError::Read)?;
        if count == 0 {
            break;
        }
        if u64::try_from(raw.len())
            .map_err(|_| PolicyError::Limit)?
            .checked_add(u64::try_from(count).map_err(|_| PolicyError::Limit)?)
            .filter(|total| *total <= pin.bytes)
            .is_none()
        {
            return Err(PolicyError::Integrity);
        }
        raw.extend_from_slice(&chunk[..count]);
        hasher.update(&chunk[..count]);
    }
    check_cancelled(cancellation)?;
    if u64::try_from(raw.len()).map_err(|_| PolicyError::Limit)? != pin.bytes
        || hasher.finalize().as_bytes() != &expected.as_bytes()
    {
        return Err(PolicyError::Integrity);
    }
    Ok(raw)
}

fn validate_resources(manifest: &ToolManifest) -> Result<(), PolicyError> {
    if manifest.schema != "rootlight.typescript_program_toolchain/1" {
        return Err(PolicyError::Schema);
    }
    if manifest.memory_bytes == 0
        || manifest.memory_bytes > MAX_MEMORY_BYTES
        || manifest.cpu_ms == 0
        || manifest.cpu_ms > MAX_CPU_MS
        || manifest.wall_ms == 0
        || manifest.wall_ms > MAX_WALL_MS
        || manifest.members.len() > 1024
    {
        return Err(PolicyError::Limit);
    }
    Ok(())
}

fn tool_bundle(
    members: Vec<ToolMember>,
    roots: &[PathBuf],
    cancellation: &Cancellation,
) -> Result<AdapterToolBundle, PolicyError> {
    let mut selected = Vec::new();
    for member in members {
        check_cancelled(cancellation)?;
        let role = match member.role.as_str() {
            "node_executable" => AdapterToolMemberRole::NodeExecutable,
            "driver" => AdapterToolMemberRole::Driver,
            "compiler" => AdapterToolMemberRole::Compiler,
            "declaration" => AdapterToolMemberRole::Declaration,
            _ => return Err(PolicyError::Tools),
        };
        selected.push(
            AdapterToolMember::new(
                role,
                member.name,
                external_file(&member.source, roots)?,
                member.bytes,
                digest(&member.blake3)?,
            )
            .map_err(|_| PolicyError::Tools)?,
        );
    }
    AdapterToolBundle::new(selected, cancellation)
        .map_err(|_| error_unless_cancelled(cancellation, PolicyError::Tools))
}

struct Provider {
    isolated: IsolatedTypeScriptProgramProvider,
}

impl FirstSliceTypeScriptProgramProvider for Provider {
    fn identity(&self) -> ContentHash {
        self.isolated.identity()
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        self.isolated.request_template()
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        compiler_capture_output(
            self.isolated.capture(request, cancellation),
            request,
            cancellation,
        )
    }

    fn capture_with_project_snapshots(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        let result = self.isolated.capture_with_project_snapshots(
            request,
            repository,
            generation,
            sources,
            cancellation,
        );
        compiler_capture_output(result, request, cancellation)
    }

    fn capture_with_execution_provenance(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<TypeScriptProgramCaptureResponse, FirstSliceTypeScriptProgramError> {
        let mut result = self
            .isolated
            .capture_with_project_snapshots(request, repository, generation, sources, cancellation)
            .map_err(|_| compiler_capture_error(cancellation))?;
        cancellation
            .check()
            .map_err(FirstSliceTypeScriptProgramError::Cancelled)?;
        if let Some(response) = result.take_reviewed_vue_response() {
            return Ok(response);
        }
        compiler_capture_output(Ok(result), request, cancellation)
            .map(TypeScriptProgramCaptureResponse::stock)
    }
}

fn compiler_capture_error(cancellation: &Cancellation) -> FirstSliceTypeScriptProgramError {
    match cancellation.check() {
        Err(error) => FirstSliceTypeScriptProgramError::Cancelled(error),
        Ok(()) => FirstSliceTypeScriptProgramError::Unavailable,
    }
}

fn compiler_capture_output(
    result: Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError>,
    request: &TypeScriptProgramRequest,
    cancellation: &Cancellation,
) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
    let unavailable = || compiler_capture_error(cancellation);
    let result = result.map_err(|_| unavailable())?;
    let encoded = if request.lookup_encoding.is_some() {
        result.into_interned_response().ok_or_else(unavailable)?
    } else {
        serde_json::to_vec(result.capture()).map_err(|_| unavailable())?
    };
    if encoded.len() > request.output_limit() {
        return Err(unavailable());
    }
    cancellation
        .check()
        .map_err(FirstSliceTypeScriptProgramError::Cancelled)?;
    Ok(encoded)
}

#[cfg(test)]
mod tests;
