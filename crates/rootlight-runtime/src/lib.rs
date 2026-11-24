//! Per-user daemon paths, private output publication, and checked discovery records.
//!
//! This crate separates owner-only preparation from read-only client validation,
//! derives every endpoint locally, and publishes sensitive artifacts atomically.

#![forbid(unsafe_code)]

use std::{
    ffi::OsStr,
    fs::{self, File, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use rootlight_ipc::Endpoint;
use rootlight_protocol::{CURRENT_PROTOCOL_MINOR, MINIMUM_PROTOCOL_MINOR};
#[cfg(unix)]
use rootlight_vfs::platform::{PlatformError, PrivateDirectory, PrivateStandaloneFile};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

mod user_paths;
pub use user_paths::user_home_dir;

pub mod startup_diagnostics;
pub mod typescript_package;

/// Maximum serialized discovery record accepted from disk.
pub const MAX_DISCOVERY_BYTES: u64 = 4 * 1024;
/// Current discovery-record schema version.
pub const DISCOVERY_SCHEMA_VERSION: u16 = 2;
/// Stable loopback port reserved for the installed Rootlight Web UI.
pub const WEB_UI_PORT: u16 = 43_127;
/// Current Web UI service-discovery schema version.
pub const WEB_DISCOVERY_SCHEMA_VERSION: u16 = 1;
/// Current private daemon protocol major version.
pub const PROTOCOL_MAJOR: u32 = 1;
/// Current private daemon protocol minor version.
pub const PROTOCOL_MINOR: u32 = CURRENT_PROTOCOL_MINOR;
/// Startup allowance for analyzer discovery and authenticated recovery contention.
///
/// This legacy allowance does not bound background generation restoration or
/// readiness after the exact owned child announces active-generation recovery.
pub const STARTUP_ACTIVE_GENERATION_RESTORE_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Child-only environment opt-in for the coordinated startup signal pipe.
pub const COORDINATED_START_SIGNAL_ENV: &str = "ROOTLIGHT_COORDINATED_START_SIGNAL";
/// Current coordinated startup signal protocol version.
pub const COORDINATED_START_SIGNAL_VERSION: &str = "1";
/// Fixed per-user configuration filename beneath the protected state directory.
pub const USER_CONFIG_FILE_NAME: &str = "config.toml";

/// Source-free daemon failures returned by the exact `rootlight-web --service` child.
///
/// Statuses 80 and 81 are reserved for this private startup boundary, outside
/// public CLI exit families and shell/signal statuses. Other child exits carry
/// no startup diagnosis and must retain the caller's generic early-exit handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebServiceStartupFailure {
    /// Coordinated daemon startup exceeded its existing readiness deadline.
    DaemonStartTimedOut,
    /// Daemon discovery, launch, or authentication failed without a finer diagnosis.
    DaemonUnavailable,
}

impl WebServiceStartupFailure {
    /// Returns the private service-child exit status.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::DaemonStartTimedOut => 80,
            Self::DaemonUnavailable => 81,
        }
    }

    /// Decodes only the reserved private service-child exit statuses.
    #[must_use]
    pub const fn from_exit_code(code: i32) -> Option<Self> {
        match code {
            80 => Some(Self::DaemonStartTimedOut),
            81 => Some(Self::DaemonUnavailable),
            _ => None,
        }
    }

    /// Returns the closed public diagnostic label without process data.
    #[must_use]
    pub const fn diagnostic_reason(self) -> &'static str {
        match self {
            Self::DaemonStartTimedOut => "daemon_start_timeout",
            Self::DaemonUnavailable => "daemon_unavailable",
        }
    }
}

/// Source-free failures returned by the exact `rootlight --update-health-probe` child.
///
/// Statuses 82 through 88 identify stages of this private probe only. Callers
/// must treat all other statuses and signal termination as unclassified failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateHealthProbeFailure {
    /// Coordinated daemon startup exceeded its existing readiness deadline.
    DaemonStartTimedOut,
    /// Daemon discovery, launch, or authentication failed before the health request.
    DaemonStartFailed,
    /// The started daemon did not complete the health request successfully.
    HealthRpcFailed,
    /// The health response reported that the daemon was not ready.
    HealthNotReady,
    /// The isolated probe did not own the daemon it contacted.
    OwnershipMissing,
    /// The owned daemon did not shut down successfully.
    ShutdownFailed,
    /// Private filesystem, runtime, or identity preparation failed.
    PreparationFailed,
}

impl UpdateHealthProbeFailure {
    /// Returns the private probe-child exit status.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::DaemonStartTimedOut => 82,
            Self::DaemonStartFailed => 83,
            Self::HealthRpcFailed => 84,
            Self::HealthNotReady => 85,
            Self::OwnershipMissing => 86,
            Self::ShutdownFailed => 87,
            Self::PreparationFailed => 88,
        }
    }

    /// Decodes only the reserved private probe-child exit statuses.
    #[must_use]
    pub const fn from_exit_code(code: i32) -> Option<Self> {
        match code {
            82 => Some(Self::DaemonStartTimedOut),
            83 => Some(Self::DaemonStartFailed),
            84 => Some(Self::HealthRpcFailed),
            85 => Some(Self::HealthNotReady),
            86 => Some(Self::OwnershipMissing),
            87 => Some(Self::ShutdownFailed),
            88 => Some(Self::PreparationFailed),
            _ => None,
        }
    }

    /// Returns the closed diagnostic label without process or source data.
    #[must_use]
    pub const fn diagnostic_reason(self) -> &'static str {
        match self {
            Self::DaemonStartTimedOut => "daemon_start_timeout",
            Self::DaemonStartFailed => "daemon_start_failed",
            Self::HealthRpcFailed => "health_rpc_failed",
            Self::HealthNotReady => "health_not_ready",
            Self::OwnershipMissing => "ownership_missing",
            Self::ShutdownFailed => "shutdown_failed",
            Self::PreparationFailed => "preparation_failed",
        }
    }
}

/// Resolves an existing executable beneath the trusted Windows system root.
///
/// The returned path is canonical, remains beneath the canonical `SystemRoot`,
/// contains no reparse-point component, and names a nonempty regular file.
///
/// # Errors
///
/// Returns [`RuntimeError::WindowsSystemExecutablePolicy`] when `SystemRoot`
/// or `relative_path` violates the trusted executable policy, or when filesystem
/// validation cannot establish the boundary.
#[cfg(windows)]
pub fn trusted_windows_system_executable(relative_path: &Path) -> Result<PathBuf, RuntimeError> {
    let system_root =
        std::env::var_os("SystemRoot").ok_or(RuntimeError::WindowsSystemExecutablePolicy(None))?;
    trusted_windows_system_executable_in(Path::new(&system_root), relative_path)
}

/// One exact-child startup state published through the coordinator-owned pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatedStartupSignal {
    /// No active durable generation requires pre-readiness restoration.
    NoRecovery,
    /// The exact child is about to restore at least one active generation.
    ActiveGenerationRestore,
}

impl CoordinatedStartupSignal {
    const NO_RECOVERY_BYTE: u8 = b'N';
    const ACTIVE_GENERATION_RESTORE_BYTE: u8 = b'R';

    /// Encodes the fixed-width startup signal.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::NoRecovery => Self::NO_RECOVERY_BYTE,
            Self::ActiveGenerationRestore => Self::ACTIVE_GENERATION_RESTORE_BYTE,
        }
    }

    /// Decodes one fixed-width startup signal.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            Self::NO_RECOVERY_BYTE => Some(Self::NoRecovery),
            Self::ACTIVE_GENERATION_RESTORE_BYTE => Some(Self::ActiveGenerationRestore),
            _ => None,
        }
    }
}

const ENDPOINT_ID_PREFIX: &str = "daemon-";
const ENDPOINT_ID_HEX_BYTES: usize = 32;
#[cfg(unix)]
const ENDPOINT_ID_SUFFIX: &str = ".sock";
#[cfg(windows)]
const ENDPOINT_ID_SUFFIX: &str = "";
#[cfg(target_os = "macos")]
const MACOS_UNIX_SOCKET_PATH_MAX: usize = 103;
#[cfg(target_os = "macos")]
const MACOS_RUNTIME_DIR_NAME: &str = "rl";

/// Resolved private paths for one user's Rootlight daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    state_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl RuntimePaths {
    /// Resolves operating-system standard state and runtime locations.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::UserDirectoriesUnavailable`] when current-user
    /// application directories cannot be resolved. On macOS, also returns a
    /// path or security error when the session temporary directory is not
    /// private or cannot hold the maximum daemon endpoint path.
    pub fn resolve() -> Result<Self, RuntimeError> {
        let state_dir =
            user_paths::default_state_dir().ok_or(RuntimeError::UserDirectoriesUnavailable)?;
        #[cfg(target_os = "macos")]
        let runtime_dir = macos_default_runtime_dir()?;
        #[cfg(windows)]
        let runtime_dir = windows_default_runtime_dir(&state_dir)?;
        #[cfg(all(not(target_os = "macos"), not(windows)))]
        let runtime_dir =
            user_paths::default_runtime_dir().unwrap_or_else(|| state_dir.join("runtime"));
        Self::new(state_dir, runtime_dir)
    }

    /// Creates an explicit path set for tests and administrative overrides.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidDirectory`] for non-absolute, aliased, or
    /// unsupported platform paths.
    pub fn new(state_dir: PathBuf, runtime_dir: PathBuf) -> Result<Self, RuntimeError> {
        validate_directory_path(&state_dir)?;
        validate_directory_path(&runtime_dir)?;
        Ok(Self {
            state_dir,
            runtime_dir,
        })
    }

    /// Creates and verifies owner-only state and runtime directories.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when a directory cannot be created or made private.
    pub fn prepare_owner(&self) -> Result<(), RuntimeError> {
        prepare_private_directory(&self.state_dir, PrivateScope::Account)?;
        prepare_private_directory(&self.runtime_dir, PrivateScope::Session)
    }

    /// Completes a validated partial owner setup created by a concurrent starter.
    ///
    /// Existing directories are validated without mutation; only the absent peer is
    /// created and secured. This keeps ordinary clients read-only once setup completes.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::OwnerSetupIncomplete`] when both directories vanish,
    /// or a security/IO error when an existing artifact fails validation.
    pub fn complete_owner_setup(&self) -> Result<(), RuntimeError> {
        let state_exists = self.state_dir.try_exists().map_err(RuntimeError::Io)?;
        let runtime_exists = self.runtime_dir.try_exists().map_err(RuntimeError::Io)?;
        match (state_exists, runtime_exists) {
            (true, true) => self.validate_client(),
            (true, false) => {
                validate_private_directory(&self.state_dir, PrivateScope::Account)?;
                prepare_private_directory(&self.runtime_dir, PrivateScope::Session)
            }
            (false, true) => {
                validate_private_directory(&self.runtime_dir, PrivateScope::Session)?;
                prepare_private_directory(&self.state_dir, PrivateScope::Account)
            }
            (false, false) => Err(RuntimeError::OwnerSetupIncomplete),
        }
    }

    /// Preserves the initial owner-preparation API for standalone callers.
    ///
    /// # Errors
    ///
    /// Returns a typed directory privacy failure.
    pub fn prepare(&self) -> Result<(), RuntimeError> {
        self.prepare_owner()
    }

    /// Validates existing runtime artifacts without creating or changing them.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InsecureDirectory`] when either directory is absent,
    /// aliased, foreign-owned, or not private to the current user.
    pub fn validate_client(&self) -> Result<(), RuntimeError> {
        validate_private_directory(&self.state_dir, PrivateScope::Account)?;
        validate_private_directory(&self.runtime_dir, PrivateScope::Session)
    }

    /// Reports whether client runtime directories are both absent.
    ///
    /// Partial absence is reported separately after every existing directory passes
    /// the full owner and privacy policy, so callers can distinguish setup races from
    /// hostile filesystem artifacts.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::OwnerSetupIncomplete`] for one validated directory,
    /// or a security/IO error for an existing artifact that fails validation.
    pub fn client_directories_absent(&self) -> Result<bool, RuntimeError> {
        let state_exists = self.state_dir.try_exists().map_err(RuntimeError::Io)?;
        let runtime_exists = self.runtime_dir.try_exists().map_err(RuntimeError::Io)?;
        if !state_exists && !runtime_exists {
            return Ok(true);
        }
        if state_exists {
            validate_private_directory(&self.state_dir, PrivateScope::Account)?;
        }
        if runtime_exists {
            validate_private_directory(&self.runtime_dir, PrivateScope::Session)?;
        }
        if state_exists && runtime_exists {
            Ok(false)
        } else {
            Err(RuntimeError::OwnerSetupIncomplete)
        }
    }

    /// Removes every Rootlight-owned state and runtime artifact for this user.
    ///
    /// Both existing roots are fully validated before either is removed. This
    /// keeps a hostile replacement at one path from causing partial cleanup at
    /// the other, while `remove_dir_all` removes links themselves rather than
    /// following them.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when an existing root is not an owner-private
    /// directory or when complete removal cannot be confirmed.
    pub fn purge_owner(&self) -> Result<(), RuntimeError> {
        let state_exists = self.state_dir.try_exists().map_err(RuntimeError::Io)?;
        let runtime_exists = self.runtime_dir.try_exists().map_err(RuntimeError::Io)?;
        if state_exists {
            validate_private_directory(&self.state_dir, PrivateScope::Account)?;
        }
        if runtime_exists {
            validate_private_directory(&self.runtime_dir, PrivateScope::Session)?;
        }

        if self.runtime_dir.starts_with(&self.state_dir) {
            remove_private_tree_if_present(&self.state_dir)?;
        } else if self.state_dir.starts_with(&self.runtime_dir) {
            remove_private_tree_if_present(&self.runtime_dir)?;
        } else {
            remove_private_tree_if_present(&self.runtime_dir)?;
            remove_private_tree_if_present(&self.state_dir)?;
        }
        remove_empty_rootlight_parent(&self.state_dir)?;
        remove_empty_rootlight_parent(&self.runtime_dir)
    }

    /// Returns the durable per-user state directory.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the transient per-user runtime directory.
    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Returns the protected per-user configuration path.
    #[must_use]
    pub fn user_config_path(&self) -> PathBuf {
        self.state_dir.join(USER_CONFIG_FILE_NAME)
    }

    /// Reads the optional per-user configuration through its protected parent.
    ///
    /// The state directory and retained file descriptor must remain owner
    /// private, single-linked, regular, and stable for the full bounded read.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InsecureUserConfig`] when the file violates the
    /// private-file policy, [`RuntimeError::UserConfigTooLarge`] when it exceeds
    /// `maximum_bytes`, or [`RuntimeError::Io`] for other filesystem failures.
    pub fn read_user_config(&self, maximum_bytes: u64) -> Result<Option<Vec<u8>>, RuntimeError> {
        self.read_user_config_file(OsStr::new(USER_CONFIG_FILE_NAME), maximum_bytes)
    }

    /// Reads an optional account-private configuration file from the state root.
    ///
    /// `file_name` must be one normal filename, without separators, stream syntax
    /// or platform-dependent trailing-dot/space aliases. The protected parent,
    /// owner policy, stable file identity and byte bound match [`Self::read_user_config`].
    /// The caller interprets the contents and decides which fixed policy name to use.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InsecureUserConfig`] for an invalid filename or
    /// insecure file, [`RuntimeError::UserConfigTooLarge`] for excessive content,
    /// and [`RuntimeError::Io`] for other filesystem failures.
    pub fn read_user_config_file(
        &self,
        file_name: &OsStr,
        maximum_bytes: u64,
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        read_optional_private_config(&self.state_dir, file_name, maximum_bytes, || Ok(()))
    }

    #[cfg(test)]
    fn read_user_config_with_check(
        &self,
        maximum_bytes: u64,
        check: impl FnOnce() -> Result<(), RuntimeError>,
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        read_optional_private_config(
            &self.state_dir,
            OsStr::new(USER_CONFIG_FILE_NAME),
            maximum_bytes,
            check,
        )
    }

    /// Returns the exclusive catalog-writer lock path.
    #[must_use]
    pub fn writer_lock_path(&self) -> PathBuf {
        self.state_dir.join("catalog.writer.lock")
    }

    /// Returns the short-lived daemon startup-arbitration lock path.
    #[must_use]
    pub fn launch_lock_path(&self) -> PathBuf {
        self.runtime_dir.join("daemon.launch.lock")
    }

    /// Acquires short-lived startup authority for this logon session.
    ///
    /// The persistent file is private and no-follow opened. Ownership follows the
    /// file handle, so process termination releases authority without PID probing.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LaunchBusy`] while another process coordinates startup,
    /// or a typed runtime security or filesystem failure.
    pub fn acquire_launch_lock(&self) -> Result<LaunchLock, RuntimeError> {
        validate_private_directory(&self.runtime_dir, PrivateScope::Session)?;
        LaunchLock::acquire(&self.launch_lock_path())
    }

    /// Returns the durable operation journal path.
    #[must_use]
    pub fn operation_journal_path(&self) -> PathBuf {
        self.state_dir.join("operations.sqlite3")
    }

    /// Returns the checked discovery-record path.
    #[must_use]
    pub fn discovery_path(&self) -> PathBuf {
        self.runtime_dir.join("daemon.json")
    }

    /// Returns the checked Web UI service-discovery path.
    #[must_use]
    pub fn web_discovery_path(&self) -> PathBuf {
        self.runtime_dir.join("web.json")
    }

    /// Derives the strict endpoint identifier for an instance nonce.
    #[must_use]
    pub fn endpoint_id(&self, nonce: [u8; 16]) -> String {
        format!(
            "{ENDPOINT_ID_PREFIX}{}{ENDPOINT_ID_SUFFIX}",
            encode_nonce(nonce)
        )
    }

    /// Derives a nonce-specific endpoint inside the private runtime namespace.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidEndpoint`] if the endpoint is not representable.
    pub fn endpoint(&self, nonce: [u8; 16]) -> Result<Endpoint, RuntimeError> {
        self.endpoint_from_id(&self.endpoint_id(nonce), nonce)
    }

    /// Applies and verifies the account-private policy on an exclusively opened Windows output.
    ///
    /// The caller must keep the handle open until content synchronization completes. On
    /// The handle must deny read, write, and delete sharing from creation onward so inherited
    /// directory permissions cannot expose or replace the object before its protected DACL is
    /// installed. Unix output creation is owned by the descriptor-bound VFS boundary.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when handle metadata, ownership, permissions, reparse-point,
    /// or Windows DACL validation fails.
    #[cfg(windows)]
    fn secure_private_output_file(file: &mut File) -> Result<(), RuntimeError> {
        let metadata = file.metadata().map_err(RuntimeError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(RuntimeError::InsecureOutputFile);
        }
        use std::os::windows::fs::MetadataExt as _;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(RuntimeError::InsecureOutputFile);
        }
        apply_private_windows_dacl_to_file(file, PrivateScope::Account)?;
        verify_private_windows_file_dacl(file, PrivateScope::Account)?;
        Ok(())
    }

    /// Writes a checked discovery record after the daemon endpoint is bound.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for validation, serialization, or atomic publication failures.
    pub fn publish(&self, record: &DiscoveryRecord) -> Result<(), RuntimeError> {
        self.validate_client()?;
        record.validate(self)?;
        publish_discovery_json(&self.runtime_dir, &self.discovery_path(), "daemon-", record)
    }

    /// Reads and validates the currently published daemon identity.
    ///
    /// The same no-follow handle supplies metadata and bounded bytes, preventing a
    /// metadata/read replacement race.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for missing, oversized, malformed, or foreign records.
    pub fn discover(&self) -> Result<DiscoveryRecord, RuntimeError> {
        self.validate_client()?;
        let record: DiscoveryRecord = discover_json(&self.discovery_path())?;
        record.validate(self)?;
        Ok(record)
    }

    /// Removes the record only when it still names the supplied daemon instance.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when a matching record cannot be removed.
    pub fn remove_discovery_if_matches(&self, nonce: [u8; 16]) -> Result<(), RuntimeError> {
        let Ok(record) = self.discover() else {
            return Ok(());
        };
        if record.instance_nonce() != nonce {
            return Ok(());
        }
        fs::remove_file(self.discovery_path()).map_err(RuntimeError::Io)?;
        sync_directory(&self.runtime_dir)
    }

    /// Atomically publishes one authenticated Web UI service identity.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for validation, serialization, or publication failures.
    pub fn publish_web(&self, record: &WebDiscoveryRecord) -> Result<(), RuntimeError> {
        self.validate_client()?;
        record.validate()?;
        publish_discovery_json(
            &self.runtime_dir,
            &self.web_discovery_path(),
            "web-",
            record,
        )
    }

    /// Reads and validates the current Web UI service identity.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for missing, oversized, malformed, or foreign records.
    pub fn discover_web(&self) -> Result<WebDiscoveryRecord, RuntimeError> {
        self.validate_client()?;
        let record: WebDiscoveryRecord = discover_json(&self.web_discovery_path())?;
        record.validate()?;
        Ok(record)
    }

    /// Removes the Web UI record only when it still names the supplied instance.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when a matching record cannot be removed.
    pub fn remove_web_discovery_if_matches(&self, nonce: [u8; 16]) -> Result<(), RuntimeError> {
        let Ok(record) = self.discover_web() else {
            return Ok(());
        };
        if record.instance_nonce() != nonce {
            return Ok(());
        }
        fs::remove_file(self.web_discovery_path()).map_err(RuntimeError::Io)?;
        sync_directory(&self.runtime_dir)
    }

    /// Removes one exact stale same-user Unix socket derived from a nonce.
    ///
    /// Regular files, links, foreign-owned sockets, and malformed names are never removed.
    ///
    /// # Errors
    ///
    /// Returns a typed validation or filesystem error.
    pub fn remove_stale_endpoint(&self, nonce: [u8; 16]) -> Result<bool, RuntimeError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

            self.validate_client()?;
            let path = self.runtime_dir.join(self.endpoint_id(nonce));
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(source) => return Err(RuntimeError::Io(source)),
            };
            if !metadata.file_type().is_socket()
                || metadata.uid() != effective_user_id()
                || metadata.mode() & 0o077 != 0
            {
                return Err(RuntimeError::InsecureEndpointArtifact);
            }
            fs::remove_file(path).map_err(RuntimeError::Io)?;
            sync_directory(&self.runtime_dir)?;
            Ok(true)
        }
        #[cfg(windows)]
        {
            let _ = nonce;
            Ok(false)
        }
    }

    fn endpoint_from_id(
        &self,
        endpoint_id: &str,
        nonce: [u8; 16],
    ) -> Result<Endpoint, RuntimeError> {
        if !valid_endpoint_id(endpoint_id, nonce) {
            return Err(RuntimeError::InvalidDiscovery);
        }
        #[cfg(unix)]
        let path = self.runtime_dir.join(endpoint_id);
        #[cfg(windows)]
        let path = PathBuf::from(format!(r"\\.\pipe\rootlight-{endpoint_id}"));
        Endpoint::new(path).map_err(RuntimeError::InvalidEndpoint)
    }
}

/// An owner-private output publication handle.
///
/// The final path is created exclusively and is visible immediately; a write
/// or commit failure can leave a partial owner-private file at that path. Unix
/// creation is handle-relative beneath a verified account-private parent.
#[derive(Debug)]
pub struct PrivateOutputFile {
    #[cfg(unix)]
    file: PrivateStandaloneFile,
    #[cfg(windows)]
    file: File,
    #[cfg(windows)]
    state: PrivateOutputState,
}

#[cfg(windows)]
#[derive(Debug)]
struct PrivateOutputState {
    parent: PathBuf,
}

impl PrivateOutputFile {
    /// Verifies that this platform can establish the private output publication boundary.
    ///
    /// This preflight does not accept or inspect an output path. Command layers can therefore call
    /// it before runtime discovery, random generation, service startup, or path validation.
    ///
    /// # Errors
    ///
    pub fn preflight() -> Result<(), RuntimeError> {
        #[cfg(unix)]
        {
            PrivateDirectory::require_supported().map_err(map_private_output_boundary)
        }
        #[cfg(windows)]
        {
            Ok(())
        }
    }

    /// Creates a new private output publication handle for `path`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Io`] when the destination cannot be created exclusively, or a
    /// private-output policy error when the retained parent is not account-private.
    pub fn create(path: &Path) -> Result<Self, RuntimeError> {
        #[cfg(unix)]
        {
            use cap_std::{ambient_authority, fs::Dir};

            let parent = output_parent(path)?;
            let parent =
                Dir::open_ambient_dir(parent, ambient_authority()).map_err(RuntimeError::Io)?;
            PrivateDirectory::verify_parent(&parent).map_err(map_private_output_boundary)?;
            let name = path
                .file_name()
                .ok_or_else(private_output_security_policy)?;
            let file = PrivateStandaloneFile::create(&parent, name)
                .map_err(map_private_output_boundary)?;
            Ok(Self { file })
        }
        #[cfg(windows)]
        {
            Self::create_direct(path)
        }
    }

    #[cfg(windows)]
    fn create_direct(path: &Path) -> Result<Self, RuntimeError> {
        let parent = output_parent(path)?.to_path_buf();
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
        };

        options
            .access_mode((FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC).0)
            .share_mode(0);
        let mut file = options.open(path).map_err(RuntimeError::Io)?;
        RuntimePaths::secure_private_output_file(&mut file)?;
        Ok(Self {
            file,
            state: PrivateOutputState { parent },
        })
    }

    /// Synchronizes the completed output.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when file or parent-directory synchronization fails. The
    /// destination is visible from [`Self::create`].
    pub fn commit(self) -> Result<(), RuntimeError> {
        #[cfg(unix)]
        {
            self.file.commit().map_err(map_private_output_boundary)
        }
        #[cfg(windows)]
        {
            let mut this = self;
            this.file.flush().map_err(RuntimeError::Io)?;
            this.file.sync_all().map_err(RuntimeError::Io)?;
            sync_directory(&this.state.parent)
        }
    }

    /// Abandons the output handle.
    ///
    /// Publication happens during [`Self::create`], so abort cannot retract the already-visible
    /// final inode.
    ///
    /// # Errors
    ///
    /// This operation currently returns successfully.
    pub fn abort(self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

impl Write for PrivateOutputFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn output_parent(path: &Path) -> Result<&Path, RuntimeError> {
    if path.file_name().is_none() {
        return Err(private_output_security_policy());
    }
    Ok(path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(".")))
}

fn private_output_security_policy() -> RuntimeError {
    RuntimeError::PrivateOutputSecurityPolicy(None)
}

#[cfg(unix)]
fn map_private_output_boundary(error: PlatformError) -> RuntimeError {
    match error {
        PlatformError::Io { source, .. } => RuntimeError::Io(source),
        other => RuntimeError::PrivateOutputSecurityPolicy(Some(io::Error::new(
            io::ErrorKind::PermissionDenied,
            other,
        ))),
    }
}

/// Exclusive short-lived authority for coordinating one daemon launch.
#[derive(Debug)]
pub struct LaunchLock {
    file: File,
}

impl LaunchLock {
    fn acquire(path: &Path) -> Result<Self, RuntimeError> {
        let file = open_private_lock_file(path, PrivateScope::Session)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(RuntimeError::LaunchBusy),
            Err(TryLockError::Error(source)) => Err(RuntimeError::Io(source)),
        }
    }
}

impl Drop for LaunchLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Strict, bounded record used by clients to authenticate one daemon instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryRecord {
    schema_version: u16,
    pid: u32,
    endpoint_id: String,
    instance_nonce: String,
    protocol_major: u32,
    protocol_minor: u32,
}

impl DiscoveryRecord {
    /// Creates a discovery record for a bound endpoint and instance nonce.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidDiscovery`] for a zero process identifier or
    /// an endpoint outside the derived Rootlight namespace.
    pub fn new(
        paths: &RuntimePaths,
        pid: u32,
        endpoint: &Endpoint,
        nonce: [u8; 16],
    ) -> Result<Self, RuntimeError> {
        let endpoint_id = paths.endpoint_id(nonce);
        if paths.endpoint_from_id(&endpoint_id, nonce)? != *endpoint {
            return Err(RuntimeError::InvalidDiscovery);
        }
        let record = Self {
            schema_version: DISCOVERY_SCHEMA_VERSION,
            pid,
            endpoint_id,
            instance_nonce: encode_nonce(nonce),
            protocol_major: PROTOCOL_MAJOR,
            protocol_minor: PROTOCOL_MINOR,
        };
        record.validate(paths)?;
        Ok(record)
    }

    /// Returns the diagnostic process identifier. It does not prove liveness.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the validated daemon endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidEndpoint`] if the retained identifier is invalid.
    pub fn endpoint(&self, paths: &RuntimePaths) -> Result<Endpoint, RuntimeError> {
        paths.endpoint_from_id(&self.endpoint_id, self.instance_nonce())
    }

    /// Returns the strict endpoint identifier.
    #[must_use]
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// Returns the decoded instance nonce.
    ///
    /// # Panics
    ///
    /// Panics only if private validated state is mutated without checked construction.
    #[must_use]
    pub fn instance_nonce(&self) -> [u8; 16] {
        let Some(nonce) = decode_nonce(&self.instance_nonce) else {
            unreachable!("validated discovery nonce remains hexadecimal");
        };
        nonce
    }

    fn validate(&self, paths: &RuntimePaths) -> Result<(), RuntimeError> {
        if self.schema_version != DISCOVERY_SCHEMA_VERSION
            || self.pid == 0
            || self.protocol_major != PROTOCOL_MAJOR
            || self.protocol_minor < MINIMUM_PROTOCOL_MINOR
        {
            return Err(RuntimeError::InvalidDiscovery);
        }
        let nonce = decode_nonce(&self.instance_nonce).ok_or(RuntimeError::InvalidDiscovery)?;
        paths.endpoint_from_id(&self.endpoint_id, nonce)?;
        Ok(())
    }
}

/// Strict owner-private record for one persistent Rootlight Web UI instance.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebDiscoveryRecord {
    schema_version: u16,
    pid: u32,
    port: u16,
    instance_nonce: String,
    control_token: String,
}

impl WebDiscoveryRecord {
    /// Creates a record for the fixed loopback service and its private control credential.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidDiscovery`] for a zero process identifier,
    /// a non-reserved port, or malformed credentials.
    pub fn new(
        pid: u32,
        port: u16,
        instance_nonce: [u8; 16],
        control_token: [u8; 32],
    ) -> Result<Self, RuntimeError> {
        let record = Self {
            schema_version: WEB_DISCOVERY_SCHEMA_VERSION,
            pid,
            port,
            instance_nonce: encode_nonce(instance_nonce),
            control_token: encode_secret(control_token),
        };
        record.validate()?;
        Ok(record)
    }

    /// Returns the diagnostic process identifier. It does not independently prove liveness.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the reserved loopback Web UI port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the decoded service-instance nonce.
    ///
    /// # Panics
    ///
    /// Panics only if validated private state is mutated without checked construction.
    #[must_use]
    pub fn instance_nonce(&self) -> [u8; 16] {
        let Some(nonce) = decode_nonce(&self.instance_nonce) else {
            unreachable!("validated Web UI discovery nonce remains hexadecimal");
        };
        nonce
    }

    /// Returns the private credential for Web UI control and browser-bootstrap issuance.
    ///
    /// Callers must not log or expose this value outside authenticated control requests.
    #[must_use]
    pub fn control_token(&self) -> &str {
        &self.control_token
    }

    fn validate(&self) -> Result<(), RuntimeError> {
        if self.schema_version != WEB_DISCOVERY_SCHEMA_VERSION
            || self.pid == 0
            || self.port != WEB_UI_PORT
            || decode_nonce(&self.instance_nonce).is_none()
            || decode_secret(&self.control_token).is_none()
        {
            return Err(RuntimeError::InvalidDiscovery);
        }
        Ok(())
    }
}

impl std::fmt::Debug for WebDiscoveryRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebDiscoveryRecord")
            .field("schema_version", &self.schema_version)
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("instance_nonce", &"[redacted]")
            .field("control_token", &"[redacted]")
            .finish()
    }
}

fn validate_directory_path(path: &Path) -> Result<(), RuntimeError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(RuntimeError::InvalidDirectory);
    }
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(RuntimeError::InvalidDirectory);
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        match path.components().next() {
            Some(std::path::Component::Prefix(prefix))
                if matches!(
                    prefix.kind(),
                    Prefix::UNC(_, _)
                        | Prefix::VerbatimUNC(_, _)
                        | Prefix::DeviceNS(_)
                        | Prefix::Verbatim(_)
                ) =>
            {
                return Err(RuntimeError::InvalidDirectory);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(windows)]
fn trusted_windows_system_executable_in(
    system_root: &Path,
    relative_path: &Path,
) -> Result<PathBuf, RuntimeError> {
    validate_windows_system_root_path(system_root)?;
    validate_windows_system_executable_relative_path(relative_path)?;
    reject_windows_reparse_components(system_root)?;

    let canonical_root = fs::canonicalize(system_root)
        .map_err(|source| RuntimeError::WindowsSystemExecutablePolicy(Some(source)))?;
    reject_windows_reparse_components(&canonical_root)?;
    let root_metadata = fs::symlink_metadata(&canonical_root)
        .map_err(|source| RuntimeError::WindowsSystemExecutablePolicy(Some(source)))?;
    if !root_metadata.file_type().is_dir() {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }

    let candidate = system_root.join(relative_path);
    reject_windows_reparse_components(&candidate)?;
    let canonical_candidate = fs::canonicalize(&candidate)
        .map_err(|source| RuntimeError::WindowsSystemExecutablePolicy(Some(source)))?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    reject_windows_reparse_components(&canonical_candidate)?;
    let metadata = fs::symlink_metadata(&canonical_candidate)
        .map_err(|source| RuntimeError::WindowsSystemExecutablePolicy(Some(source)))?;
    if !metadata.file_type().is_file() || metadata.len() == 0 {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    Ok(canonical_candidate)
}

#[cfg(windows)]
fn validate_windows_system_root_path(path: &Path) -> Result<(), RuntimeError> {
    use std::path::{Component, Prefix};

    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    let mut components = path.components();
    if !matches!(
        components.next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    ) || !matches!(components.next(), Some(Component::RootDir))
        || components.any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    Ok(())
}

#[cfg(windows)]
fn validate_windows_system_executable_relative_path(path: &Path) -> Result<(), RuntimeError> {
    use std::path::Component;

    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    Ok(())
}

#[cfg(windows)]
fn reject_windows_reparse_components(path: &Path) -> Result<(), RuntimeError> {
    let has_reparse = windows_path_has_reparse_component(path)
        .map_err(|source| RuntimeError::WindowsSystemExecutablePolicy(Some(source)))?;
    if has_reparse {
        return Err(RuntimeError::WindowsSystemExecutablePolicy(None));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivateScope {
    Account,
    Session,
}

fn prepare_private_directory(path: &Path, scope: PrivateScope) -> Result<(), RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(RuntimeError::InsecureDirectory);
        }
        Ok(_) => {}
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(RuntimeError::Io)?;
        }
        Err(source) => return Err(RuntimeError::Io(source)),
    }
    #[cfg(unix)]
    fs::set_permissions(path, unix_private_directory_permissions()).map_err(RuntimeError::Io)?;
    #[cfg(target_os = "macos")]
    {
        use cap_std::{ambient_authority, fs::Dir};

        let mut directory =
            Dir::open_ambient_dir(path, ambient_authority()).map_err(RuntimeError::Io)?;
        PrivateDirectory::secure_new_parent(&mut directory)
            .map_err(|_| RuntimeError::InsecureDirectory)?;
    }
    #[cfg(windows)]
    {
        if windows_path_has_reparse_component(path).map_err(RuntimeError::Io)? {
            return Err(RuntimeError::InsecureDirectory);
        }
        apply_private_windows_dacl(path, scope)?;
    }
    validate_private_directory(path, scope)
}

fn validate_private_directory(path: &Path, scope: PrivateScope) -> Result<(), RuntimeError> {
    let metadata = fs::symlink_metadata(path).map_err(RuntimeError::Io)?;
    if !metadata.file_type().is_dir() {
        return Err(RuntimeError::InsecureDirectory);
    }
    #[cfg(unix)]
    {
        let _ = scope;
        use std::os::unix::fs::MetadataExt as _;
        if metadata.uid() != effective_user_id() || metadata.mode() & 0o077 != 0 {
            return Err(RuntimeError::InsecureDirectory);
        }
        #[cfg(target_os = "macos")]
        {
            use cap_std::{ambient_authority, fs::Dir};

            let directory =
                Dir::open_ambient_dir(path, ambient_authority()).map_err(RuntimeError::Io)?;
            PrivateDirectory::verify_parent(&directory)
                .map_err(|_| RuntimeError::InsecureDirectory)?;
        }
    }
    #[cfg(windows)]
    {
        if metadata.file_type().is_symlink()
            || windows_path_has_reparse_component(path).map_err(RuntimeError::Io)?
        {
            return Err(RuntimeError::InsecureDirectory);
        }
        verify_private_windows_dacl(path, scope)?;
    }
    Ok(())
}

fn read_optional_private_config(
    state_dir: &Path,
    name: &OsStr,
    maximum_bytes: u64,
    check: impl FnOnce() -> Result<(), RuntimeError>,
) -> Result<Option<Vec<u8>>, RuntimeError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
    use cap_std::{
        ambient_authority,
        fs::{Dir, OpenOptions},
    };

    let valid_name = name.to_str().is_some_and(|name| {
        !name.is_empty()
            && !matches!(name, "." | "..")
            && !name.ends_with(['.', ' '])
            && !name
                .chars()
                .any(|character| matches!(character, '/' | '\\' | ':' | '\0'))
            && matches!(
                Path::new(name).components().next(),
                Some(std::path::Component::Normal(_))
            )
    });
    if !valid_name {
        return Err(RuntimeError::InsecureUserConfig);
    }
    validate_private_directory(state_dir, PrivateScope::Account)?;
    let parent = Dir::open_ambient_dir(state_dir, ambient_authority()).map_err(RuntimeError::Io)?;
    validate_config_parent_handle(&parent)?;

    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        };

        options
            .access_mode(FILE_GENERIC_READ.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_DELETE).0);
    }
    let mut file = match parent.open_with(Path::new(name), &options) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) if is_config_link_open_error(&source) => {
            return Err(RuntimeError::InsecureUserConfig);
        }
        Err(source) => return Err(RuntimeError::Io(source)),
    };
    validate_config_file_handle(&file)?;
    let before = file.metadata().map_err(RuntimeError::Io)?;
    let identity = config_file_identity(&before)?;
    if before.len() > maximum_bytes {
        return Err(RuntimeError::UserConfigTooLarge {
            maximum: maximum_bytes,
        });
    }

    check()?;
    let mut bytes = Vec::new();
    let mut bounded = (&mut file).take(maximum_bytes.saturating_add(1));
    bounded.read_to_end(&mut bytes).map_err(RuntimeError::Io)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum_bytes {
        return Err(RuntimeError::UserConfigTooLarge {
            maximum: maximum_bytes,
        });
    }
    let after = file.metadata().map_err(RuntimeError::Io)?;
    if config_file_identity(&after)? != identity
        || before.len() != after.len()
        || after.len() != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
    {
        return Err(RuntimeError::InsecureUserConfig);
    }

    let reopened = parent
        .open_with(Path::new(name), &options)
        .map_err(|_| RuntimeError::InsecureUserConfig)?;
    validate_config_file_handle(&reopened)?;
    if config_file_identity(&reopened.metadata().map_err(RuntimeError::Io)?)? != identity {
        return Err(RuntimeError::InsecureUserConfig);
    }
    Ok(Some(bytes))
}

fn is_config_link_open_error(source: &io::Error) -> bool {
    source.kind() == io::ErrorKind::InvalidInput || {
        #[cfg(unix)]
        {
            source.raw_os_error() == Some(nix::libc::ELOOP)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

fn validate_config_parent_handle(parent: &cap_std::fs::Dir) -> Result<(), RuntimeError> {
    let metadata = parent.dir_metadata().map_err(RuntimeError::Io)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(RuntimeError::InsecureDirectory);
    }
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;

        if metadata.uid() != effective_user_id() || metadata.mode() & 0o077 != 0 {
            return Err(RuntimeError::InsecureDirectory);
        }
        PrivateDirectory::verify_parent(parent).map_err(|_| RuntimeError::InsecureDirectory)?;
    }
    #[cfg(windows)]
    {
        let handle = parent
            .try_clone()
            .map(cap_std::fs::Dir::into_std_file)
            .map_err(RuntimeError::Io)?;
        verify_private_windows_file_dacl(&handle, PrivateScope::Account)
            .map_err(|_| RuntimeError::InsecureDirectory)?;
    }
    Ok(())
}

fn validate_config_file_handle(file: &cap_std::fs::File) -> Result<(), RuntimeError> {
    let _ = file;
    #[cfg(windows)]
    {
        let handle = file
            .try_clone()
            .map(cap_std::fs::File::into_std)
            .map_err(RuntimeError::Io)?;
        verify_private_windows_file_dacl(&handle, PrivateScope::Account)
            .map_err(|_| RuntimeError::InsecureUserConfig)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConfigFileIdentity {
    volume: u64,
    file: u128,
}

fn config_file_identity(
    metadata: &cap_std::fs::Metadata,
) -> Result<ConfigFileIdentity, RuntimeError> {
    use cap_fs_ext::MetadataExt as _;

    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() || metadata.nlink() != 1
    {
        return Err(RuntimeError::InsecureUserConfig);
    }
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;

        if metadata.uid() != effective_user_id() || metadata.mode() & 0o077 != 0 {
            return Err(RuntimeError::InsecureUserConfig);
        }
    }
    Ok(ConfigFileIdentity {
        volume: metadata.dev(),
        file: u128::from(metadata.ino()),
    })
}

fn remove_private_tree_if_present(path: &Path) -> Result<(), RuntimeError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(RuntimeError::Io(source)),
    }
}

fn remove_empty_rootlight_parent(path: &Path) -> Result<(), RuntimeError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let is_rootlight_directory = parent
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name.eq_ignore_ascii_case("rootlight"));
    if !is_rootlight_directory {
        return Ok(());
    }
    match fs::remove_dir(parent) {
        Ok(()) => Ok(()),
        Err(source)
            if matches!(
                source.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(source) => Err(RuntimeError::Io(source)),
    }
}

fn open_discovery_no_follow(path: &Path) -> Result<File, RuntimeError> {
    #[cfg(unix)]
    {
        use nix::{
            fcntl::{OFlag, open},
            sys::stat::Mode,
        };

        let descriptor = open(
            path,
            OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map_err(|source| RuntimeError::Io(io::Error::from_raw_os_error(source as i32)))?;
        Ok(File::from(descriptor))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        options.open(path).map_err(RuntimeError::Io)
    }
}

fn publish_discovery_json<T: Serialize>(
    runtime_dir: &Path,
    path: &Path,
    prefix: &str,
    value: &T,
) -> Result<(), RuntimeError> {
    let bytes = serde_json::to_vec(value).map_err(RuntimeError::SerializeDiscovery)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_DISCOVERY_BYTES) {
        return Err(RuntimeError::InvalidDiscovery);
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(".json.new")
        .tempfile_in(runtime_dir)
        .map_err(RuntimeError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(RuntimeError::Io)?;
    }
    temporary.write_all(&bytes).map_err(RuntimeError::Io)?;
    temporary.as_file().sync_all().map_err(RuntimeError::Io)?;
    temporary
        .persist(path)
        .map_err(|error| RuntimeError::Io(error.error))?;
    sync_directory(runtime_dir)
}

fn discover_json<T: DeserializeOwned>(path: &Path) -> Result<T, RuntimeError> {
    let file = open_discovery_no_follow(path)?;
    let metadata = file.metadata().map_err(RuntimeError::Io)?;
    validate_discovery_metadata(&metadata)?;
    let maximum = usize::try_from(MAX_DISCOVERY_BYTES)
        .map_err(|_| RuntimeError::InvalidDiscovery)?
        .checked_add(1)
        .ok_or(RuntimeError::InvalidDiscovery)?;
    let mut bytes = Vec::with_capacity(maximum);
    file.take(
        MAX_DISCOVERY_BYTES
            .checked_add(1)
            .ok_or(RuntimeError::InvalidDiscovery)?,
    )
    .read_to_end(&mut bytes)
    .map_err(RuntimeError::Io)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_DISCOVERY_BYTES) {
        return Err(RuntimeError::InvalidDiscovery);
    }
    serde_json::from_slice(&bytes).map_err(RuntimeError::DeserializeDiscovery)
}

fn open_private_lock_file(path: &Path, scope: PrivateScope) -> Result<File, RuntimeError> {
    #[cfg(unix)]
    let file = {
        use nix::{
            fcntl::{OFlag, open},
            sys::stat::Mode,
        };

        let descriptor = open(
            path,
            OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|source| RuntimeError::Io(io::Error::from_raw_os_error(source as i32)))?;
        File::from(descriptor)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let mut options = fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        let file = options.open(path).map_err(RuntimeError::Io)?;
        let metadata = file.metadata().map_err(RuntimeError::Io)?;
        use std::os::windows::fs::MetadataExt as _;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if !metadata.file_type().is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        {
            return Err(RuntimeError::InsecureLockFile);
        }
        apply_private_windows_dacl(path, scope)?;
        verify_private_windows_dacl(path, scope)?;
        file
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let _ = scope;
        let metadata = file.metadata().map_err(RuntimeError::Io)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != effective_user_id()
            || metadata.mode() & 0o077 != 0
        {
            return Err(RuntimeError::InsecureLockFile);
        }
    }
    Ok(file)
}

fn validate_discovery_metadata(metadata: &fs::Metadata) -> Result<(), RuntimeError> {
    if !metadata.file_type().is_file() || metadata.len() > MAX_DISCOVERY_BYTES {
        return Err(RuntimeError::InvalidDiscovery);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.uid() != effective_user_id() || metadata.mode() & 0o077 != 0 {
            return Err(RuntimeError::InvalidDiscovery);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(RuntimeError::InvalidDiscovery);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn private_windows_descriptor(
    scope: PrivateScope,
) -> Result<windows_permissions::LocalBox<windows_permissions::SecurityDescriptor>, RuntimeError> {
    use windows_permissions::{LocalBox, SecurityDescriptor};

    let expected_sids = windows_scope_sids(scope)?;
    let mut sddl = String::from("D:P");
    for sid in expected_sids {
        use std::fmt::Write as _;
        write!(&mut sddl, "(A;;FA;;;{sid})").map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    }
    let descriptor: LocalBox<SecurityDescriptor> = sddl
        .parse()
        .map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    Ok(descriptor)
}

#[cfg(windows)]
fn apply_private_windows_dacl_to_file(
    file: &mut File,
    scope: PrivateScope,
) -> Result<(), RuntimeError> {
    use windows_permissions::{
        constants::{SeObjectType, SecurityInformation},
        wrappers::SetSecurityInfo,
    };

    let descriptor = private_windows_descriptor(scope)?;
    let dacl = descriptor
        .dacl()
        .ok_or(RuntimeError::WindowsSecurityPolicy)?;
    SetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        Some(dacl),
        None,
    )
    .map_err(RuntimeError::Io)
}

#[cfg(windows)]
fn verify_private_windows_file_dacl(file: &File, scope: PrivateScope) -> Result<(), RuntimeError> {
    use windows_permissions::{
        constants::{SeObjectType, SecurityInformation},
        wrappers::GetSecurityInfo,
    };

    let expected_sids = windows_scope_sids(scope)?;
    let descriptor = GetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
    )
    .map_err(RuntimeError::Io)?;
    verify_windows_descriptor(&descriptor, &expected_sids)
}

#[cfg(windows)]
fn apply_private_windows_dacl(path: &Path, scope: PrivateScope) -> Result<(), RuntimeError> {
    use windows_permissions::{
        LocalBox, SecurityDescriptor,
        constants::{SeObjectType, SecurityInformation},
        wrappers::SetNamedSecurityInfo,
    };

    let descriptor: LocalBox<SecurityDescriptor> = private_windows_descriptor(scope)?;
    let dacl = descriptor
        .dacl()
        .ok_or(RuntimeError::WindowsSecurityPolicy)?;
    SetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        Some(dacl),
        None,
    )
    .map_err(RuntimeError::Io)
}

#[cfg(windows)]
fn verify_private_windows_dacl(path: &Path, scope: PrivateScope) -> Result<(), RuntimeError> {
    use windows_permissions::{
        constants::{SeObjectType, SecurityInformation},
        wrappers::GetNamedSecurityInfo,
    };

    let expected_sids = windows_scope_sids(scope)?;
    let descriptor = GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
    )
    .map_err(RuntimeError::Io)?;
    verify_windows_descriptor(&descriptor, &expected_sids)
}

#[cfg(windows)]
fn verify_windows_descriptor(
    descriptor: &windows_permissions::SecurityDescriptor,
    expected_sids: &[String],
) -> Result<(), RuntimeError> {
    use windows_permissions::{
        constants::SecurityInformation,
        wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor,
    };

    let dacl = descriptor
        .dacl()
        .ok_or(RuntimeError::WindowsSecurityPolicy)?;
    let sddl =
        ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, SecurityInformation::Dacl)
            .map_err(RuntimeError::Io)?;
    if !sddl.to_string_lossy().starts_with("D:P") {
        return Err(RuntimeError::WindowsSecurityPolicy);
    }
    let expected_count =
        u32::try_from(expected_sids.len()).map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    if dacl.len() != expected_count {
        return Err(RuntimeError::WindowsSecurityPolicy);
    }
    let mut observed_sids = Vec::with_capacity(expected_sids.len());
    for index in 0..dacl.len() {
        let ace = dacl
            .get_ace(index)
            .ok_or(RuntimeError::WindowsSecurityPolicy)?;
        if ace.ace_type() != windows_permissions::constants::AceType::ACCESS_ALLOWED_ACE_TYPE
            || ace.mask() != windows_permissions::constants::AccessRights::FileAllAccess
            || !ace.flags().is_empty()
        {
            return Err(RuntimeError::WindowsSecurityPolicy);
        }
        let sid = ace
            .sid()
            .ok_or(RuntimeError::WindowsSecurityPolicy)?
            .to_string();
        if observed_sids.contains(&sid) || !expected_sids.contains(&sid) {
            return Err(RuntimeError::WindowsSecurityPolicy);
        }
        observed_sids.push(sid);
    }
    if !expected_sids.iter().all(|sid| observed_sids.contains(sid)) {
        return Err(RuntimeError::WindowsSecurityPolicy);
    }
    Ok(())
}

#[cfg(windows)]
fn windows_scope_sids(scope: PrivateScope) -> Result<Vec<String>, RuntimeError> {
    use nt_token::OwnedToken;
    use windows::Win32::Security::TOKEN_QUERY;

    let token = OwnedToken::from_current_process(TOKEN_QUERY)
        .map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    let account_sid = token
        .user()
        .and_then(|sid| sid.to_string())
        .map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    match scope {
        PrivateScope::Account => Ok(vec![account_sid]),
        PrivateScope::Session => {
            let mut sids = vec![account_sid];
            // The logon SID still isolates each default runtime path, while the
            // account SID lets that same user reclaim an explicit path after sign-in.
            sids.extend(windows_logon_sids(&token)?);
            Ok(sids)
        }
    }
}

#[cfg(windows)]
fn windows_logon_sids(token: &nt_token::OwnedToken) -> Result<Vec<String>, RuntimeError> {
    let sids = token
        .logon_sid()
        .map_err(|_| RuntimeError::WindowsSecurityPolicy)?
        .into_iter()
        .map(|group| {
            group
                .sid()
                .to_string()
                .map_err(|_| RuntimeError::WindowsSecurityPolicy)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if sids.is_empty() {
        return Err(RuntimeError::WindowsSecurityPolicy);
    }
    Ok(sids)
}

#[cfg(windows)]
fn windows_default_runtime_dir(state_dir: &Path) -> Result<PathBuf, RuntimeError> {
    use nt_token::OwnedToken;
    use windows::Win32::Security::TOKEN_QUERY;

    let token = OwnedToken::from_current_process(TOKEN_QUERY)
        .map_err(|_| RuntimeError::WindowsSecurityPolicy)?;
    let logon_sids = windows_logon_sids(&token)?;
    let [logon_sid] = logon_sids.as_slice() else {
        return Err(RuntimeError::WindowsSecurityPolicy);
    };
    if !logon_sid
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-'))
    {
        return Err(RuntimeError::WindowsSecurityPolicy);
    }

    // Session ACLs name a logon SID, so a stable account path becomes
    // inaccessible after the next sign-in. Binding the path to the same SID
    // prevents a stale session-private directory from blocking a new daemon.
    Ok(state_dir.join(format!("runtime-{logon_sid}")))
}

#[cfg(windows)]
fn windows_path_has_reparse_component(path: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt as _;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    for current in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if current.as_os_str().is_empty() {
            continue;
        }
        let metadata = fs::symlink_metadata(current)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn valid_endpoint_id(value: &str, nonce: [u8; 16]) -> bool {
    let expected = format!(
        "{ENDPOINT_ID_PREFIX}{}{ENDPOINT_ID_SUFFIX}",
        encode_nonce(nonce)
    );
    value.len() == ENDPOINT_ID_PREFIX.len() + ENDPOINT_ID_HEX_BYTES + ENDPOINT_ID_SUFFIX.len()
        && value == expected
}

#[cfg(unix)]
fn unix_private_directory_permissions() -> fs::Permissions {
    use std::os::unix::fs::PermissionsExt as _;
    fs::Permissions::from_mode(0o700)
}

#[cfg(unix)]
fn effective_user_id() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(target_os = "macos")]
fn macos_default_runtime_dir() -> Result<PathBuf, RuntimeError> {
    macos_runtime_dir_in(&std::env::temp_dir())
}

#[cfg(target_os = "macos")]
fn macos_runtime_dir_in(root: &Path) -> Result<PathBuf, RuntimeError> {
    validate_private_directory(root, PrivateScope::Session)?;
    let runtime = root.join(MACOS_RUNTIME_DIR_NAME);
    // Darwin's AF_UNIX path ceiling cannot represent a socket beneath the
    // standard Application Support path. The OS-provided temporary parent is
    // user-private, so another local account cannot reserve this child first.
    let endpoint = runtime.join(format!(
        "{ENDPOINT_ID_PREFIX}{}{ENDPOINT_ID_SUFFIX}",
        encode_nonce([u8::MAX; 16])
    ));
    use std::os::unix::ffi::OsStrExt as _;
    if endpoint.as_os_str().as_bytes().len() > MACOS_UNIX_SOCKET_PATH_MAX {
        return Err(RuntimeError::InvalidDirectory);
    }
    Ok(runtime)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), RuntimeError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(RuntimeError::Io)
}

#[cfg(windows)]
fn sync_directory(_path: &Path) -> Result<(), RuntimeError> {
    Ok(())
}

fn encode_nonce(nonce: [u8; 16]) -> String {
    encode_hex(nonce)
}

fn encode_secret(secret: [u8; 32]) -> String {
    encode_hex(secret)
}

fn encode_hex<const N: usize>(bytes: [u8; N]) -> String {
    let mut encoded = String::with_capacity(N.saturating_mul(2));
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

fn decode_nonce(value: &str) -> Option<[u8; 16]> {
    decode_hex(value)
}

fn decode_secret(value: &str) -> Option<[u8; 32]> {
    decode_hex(value)
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N.checked_mul(2)?
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let mut decoded = [0_u8; N];
    for (index, output) in decoded.iter_mut().enumerate() {
        let start = index.checked_mul(2)?;
        *output = u8::from_str_radix(value.get(start..start + 2)?, 16).ok()?;
    }
    Some(decoded)
}

/// Per-user path and discovery failures.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    /// Operating-system current-user directories were unavailable.
    #[error("current-user application directories are unavailable")]
    UserDirectoriesUnavailable,
    /// A configured directory was not an absolute normalized path.
    #[error("daemon directory is invalid")]
    InvalidDirectory,
    /// Owner startup has created only one of the two validated private directories.
    #[error("daemon owner directory setup is incomplete")]
    OwnerSetupIncomplete,
    /// A directory did not satisfy the private-user filesystem policy.
    #[error("daemon directory permissions are insecure")]
    InsecureDirectory,
    /// A discovery record failed schema, bounds, or namespace validation.
    #[error("daemon discovery record is invalid")]
    InvalidDiscovery,
    /// A stale endpoint artifact was not a removable same-user private socket.
    #[error("daemon endpoint artifact is insecure")]
    InsecureEndpointArtifact,
    /// A persistent startup lock artifact violated the private-file policy.
    #[error("daemon startup lock artifact is insecure")]
    InsecureLockFile,
    /// A user-selected protected output violated the private-file policy.
    #[error("protected output file is insecure")]
    InsecureOutputFile,
    /// The per-user configuration violated the private-file policy.
    #[error("per-user configuration file is insecure")]
    InsecureUserConfig,
    /// The per-user configuration exceeded its caller-supplied read bound.
    #[error("per-user configuration exceeds its byte limit; maximum is {maximum}")]
    UserConfigTooLarge {
        /// Maximum accepted configuration bytes.
        maximum: u64,
    },
    /// The platform could not establish the private output publication boundary.
    ///
    /// The optional source retains internal operating-system context when the boundary operation
    /// itself failed.
    #[error("protected output security policy failed")]
    PrivateOutputSecurityPolicy(#[source] Option<io::Error>),
    /// A private output cleanup boundary failed.
    ///
    /// Retained for compatibility with callers that classify cleanup separately from publication;
    /// the current output owner normally abandons a partial private file by closing its handle.
    #[error("protected output cleanup failed")]
    PrivateOutputCleanup(#[source] io::Error),
    /// Another process currently owns startup authority.
    #[error("daemon startup is already in progress")]
    LaunchBusy,
    /// Windows token, reparse-point, or ACL verification failed.
    #[error("daemon Windows security policy failed")]
    WindowsSecurityPolicy,
    /// A Windows system executable could not be confined to the trusted system root.
    ///
    /// The optional source retains filesystem context without exposing rejected
    /// attacker-controlled path input in diagnostics.
    #[error("Windows system executable security policy failed")]
    WindowsSystemExecutablePolicy(#[source] Option<io::Error>),
    /// The endpoint failed platform transport validation.
    #[error("daemon endpoint is invalid")]
    InvalidEndpoint(#[source] rootlight_ipc::IpcError),
    /// Discovery serialization failed.
    #[error("daemon discovery serialization failed")]
    SerializeDiscovery(#[source] serde_json::Error),
    /// Discovery deserialization failed.
    #[error("daemon discovery deserialization failed")]
    DeserializeDiscovery(#[source] serde_json::Error),
    /// A runtime filesystem operation failed.
    #[error("daemon runtime filesystem operation failed")]
    Io(#[source] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_probe_statuses_reject_unreserved_and_other_private_codes() {
        for (failure, code, reason) in [
            (
                UpdateHealthProbeFailure::DaemonStartTimedOut,
                82,
                "daemon_start_timeout",
            ),
            (
                UpdateHealthProbeFailure::DaemonStartFailed,
                83,
                "daemon_start_failed",
            ),
            (
                UpdateHealthProbeFailure::HealthRpcFailed,
                84,
                "health_rpc_failed",
            ),
            (
                UpdateHealthProbeFailure::HealthNotReady,
                85,
                "health_not_ready",
            ),
            (
                UpdateHealthProbeFailure::OwnershipMissing,
                86,
                "ownership_missing",
            ),
            (
                UpdateHealthProbeFailure::ShutdownFailed,
                87,
                "shutdown_failed",
            ),
            (
                UpdateHealthProbeFailure::PreparationFailed,
                88,
                "preparation_failed",
            ),
        ] {
            assert_eq!(failure.exit_code(), code);
            assert_eq!(failure.diagnostic_reason(), reason);
            assert_eq!(
                UpdateHealthProbeFailure::from_exit_code(i32::from(code)),
                Some(failure)
            );
        }
        for code in -1..=256 {
            if !(82..=88).contains(&code) {
                assert_eq!(UpdateHealthProbeFailure::from_exit_code(code), None);
            }
        }
        assert_eq!(UpdateHealthProbeFailure::from_exit_code(i32::MIN), None);
        assert_eq!(UpdateHealthProbeFailure::from_exit_code(i32::MAX), None);
    }

    #[test]
    fn service_startup_statuses_reject_every_unreserved_exit_code() {
        for (failure, code, reason) in [
            (
                WebServiceStartupFailure::DaemonStartTimedOut,
                80,
                "daemon_start_timeout",
            ),
            (
                WebServiceStartupFailure::DaemonUnavailable,
                81,
                "daemon_unavailable",
            ),
        ] {
            assert_eq!(failure.exit_code(), code);
            assert_eq!(failure.diagnostic_reason(), reason);
            assert_eq!(
                WebServiceStartupFailure::from_exit_code(i32::from(code)),
                Some(failure)
            );
        }
        for code in -1..=256 {
            if ![80, 81].contains(&code) {
                assert_eq!(WebServiceStartupFailure::from_exit_code(code), None);
            }
        }
        assert_eq!(WebServiceStartupFailure::from_exit_code(i32::MIN), None);
        assert_eq!(WebServiceStartupFailure::from_exit_code(i32::MAX), None);
    }

    #[test]
    fn coordinated_startup_signals_round_trip_and_reject_unknown_bytes() {
        for signal in [
            CoordinatedStartupSignal::NoRecovery,
            CoordinatedStartupSignal::ActiveGenerationRestore,
        ] {
            assert_eq!(
                CoordinatedStartupSignal::from_byte(signal.to_byte()),
                Some(signal)
            );
        }
        assert_eq!(CoordinatedStartupSignal::from_byte(b'?'), None);
    }

    #[cfg(windows)]
    #[test]
    fn session_acl_retains_account_authority_across_logons() {
        use nt_token::OwnedToken;
        use windows::Win32::Security::TOKEN_QUERY;

        let token =
            OwnedToken::from_current_process(TOKEN_QUERY).expect("current process token opens");
        let account_sid = token
            .user()
            .and_then(|sid| sid.to_string())
            .expect("account SID formats");
        let logon_sids = token
            .logon_sid()
            .expect("logon SID is available")
            .into_iter()
            .map(|group| group.sid().to_string().expect("logon SID formats"))
            .collect::<Vec<_>>();
        let session_sids =
            windows_scope_sids(PrivateScope::Session).expect("session principals resolve");

        assert!(session_sids.contains(&account_sid));
        assert!(!logon_sids.is_empty(), "interactive token has a logon SID");
        assert!(
            logon_sids
                .iter()
                .all(|logon_sid| session_sids.contains(logon_sid))
        );
    }

    #[cfg(windows)]
    #[test]
    fn default_windows_runtime_is_bound_to_the_current_logon_session() {
        let state = Path::new(r"C:\Users\fixture\AppData\Local\rootlight");
        let first = windows_default_runtime_dir(state).expect("default Windows runtime resolves");
        let second = windows_default_runtime_dir(state).expect("same logon session resolves again");
        let resolved = RuntimePaths::resolve().expect("default runtime paths resolve");
        let component = first
            .file_name()
            .and_then(OsStr::to_str)
            .expect("runtime component is Unicode");

        assert_eq!(first, second);
        assert_eq!(
            resolved.runtime_dir(),
            windows_default_runtime_dir(resolved.state_dir())
                .expect("resolved state produces the default runtime")
        );
        assert_eq!(first.parent(), Some(state));
        assert_ne!(first, state.join("runtime"));
        assert!(component.starts_with("runtime-S-"));
        assert!(
            component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-'))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_macos_runtime_keeps_daemon_socket_representable() {
        use std::os::unix::ffi::OsStrExt as _;

        let runtime = macos_default_runtime_dir().expect("default macOS runtime resolves");
        let socket = runtime.join(format!(
            "{ENDPOINT_ID_PREFIX}{}{ENDPOINT_ID_SUFFIX}",
            encode_nonce([u8::MAX; 16])
        ));

        assert_eq!(runtime.parent(), Some(std::env::temp_dir().as_path()));
        assert!(
            socket.as_os_str().as_bytes().len() <= MACOS_UNIX_SOCKET_PATH_MAX,
            "default macOS daemon socket exceeds Darwin's AF_UNIX path ceiling"
        );
        assert_eq!(
            RuntimePaths::resolve()
                .expect("default macOS paths resolve")
                .runtime_dir(),
            runtime
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_runtime_rejects_a_shared_temporary_parent() {
        use std::os::unix::fs::PermissionsExt as _;

        let temporary = tempfile::tempdir().expect("temporary directory creates");
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o777))
            .expect("test parent becomes shared");

        assert!(matches!(
            macos_runtime_dir_in(temporary.path()),
            Err(RuntimeError::InsecureDirectory)
        ));
    }

    fn private_tempdir() -> tempfile::TempDir {
        // Keep generated socket paths below macOS's fixed AF_UNIX ceiling.
        #[cfg(target_os = "macos")]
        let temporary = tempfile::Builder::new()
            .prefix("rootlight-")
            .tempdir_in("/tmp")
            .expect("short private temporary directory is available");
        #[cfg(not(target_os = "macos"))]
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))
                .expect("temporary directory becomes private");
        }
        temporary
    }

    fn private_output_path(temporary: &tempfile::TempDir, name: &str) -> PathBuf {
        temporary.path().join(name)
    }

    fn paths() -> (tempfile::TempDir, RuntimePaths) {
        let temporary = private_tempdir();
        let state = temporary.path().join("state");
        let runtime = temporary.path().join("runtime");
        let paths = RuntimePaths::new(state, runtime).expect("explicit paths are valid");
        paths.prepare_owner().expect("private directories prepare");
        (temporary, paths)
    }

    fn write_private_user_config(paths: &RuntimePaths, bytes: &[u8]) {
        fs::write(paths.user_config_path(), bytes).expect("user configuration writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(paths.user_config_path(), fs::Permissions::from_mode(0o600))
                .expect("user configuration becomes private");
        }
        #[cfg(windows)]
        apply_private_windows_dacl(&paths.user_config_path(), PrivateScope::Account)
            .expect("user configuration DACL becomes private");
    }

    #[test]
    fn optional_user_config_absence_is_not_an_error() {
        let (_temporary, paths) = paths();

        assert_eq!(
            paths
                .read_user_config(256 * 1024)
                .expect("absent user configuration is optional"),
            None
        );
    }

    #[test]
    fn user_config_reads_private_bounded_bytes() {
        let (_temporary, paths) = paths();
        write_private_user_config(&paths, b"version = \"1.2\"\n");

        assert_eq!(
            paths
                .read_user_config(256 * 1024)
                .expect("private user configuration reads"),
            Some(b"version = \"1.2\"\n".to_vec())
        );
    }

    #[test]
    fn named_user_config_reads_optional_private_bounded_content() {
        let (_temporary, paths) = paths();
        let name = OsStr::new("compiler-policy.json");
        assert_eq!(
            paths
                .read_user_config_file(name, 4)
                .expect("named private policy reads"),
            None
        );
        write_private_user_config(&paths, b"1234");
        fs::rename(paths.user_config_path(), paths.state_dir().join(name))
            .expect("private policy keeps its security metadata");

        assert_eq!(
            paths
                .read_user_config_file(name, 4)
                .expect("named private policy reads"),
            Some(b"1234".to_vec())
        );
        assert_eq!(
            paths
                .read_user_config(4)
                .expect("ordinary configuration remains absent"),
            None
        );
        assert!(matches!(
            paths.read_user_config_file(name, 3),
            Err(RuntimeError::UserConfigTooLarge { maximum: 3 })
        ));
    }

    #[test]
    fn named_user_config_rejects_paths_and_platform_aliases() {
        let (_temporary, paths) = paths();
        for name in [
            "",
            ".",
            "..",
            "../policy.json",
            "nested/policy.json",
            "nested\\policy.json",
            "/policy.json",
            "C:policy.json",
            "policy.json:stream",
            "policy.json.",
            "policy.json ",
            "policy\0.json",
        ] {
            assert!(
                matches!(
                    paths.read_user_config_file(OsStr::new(name), 1024),
                    Err(RuntimeError::InsecureUserConfig)
                ),
                "invalid private policy name was accepted: {name:?}"
            );
        }
    }

    #[test]
    fn user_config_rejects_oversized_content() {
        let (_temporary, paths) = paths();
        write_private_user_config(&paths, b"12345");

        assert!(matches!(
            paths.read_user_config(4),
            Err(RuntimeError::UserConfigTooLarge { maximum: 4 })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn user_config_rejects_non_private_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_temporary, paths) = paths();
        write_private_user_config(&paths, b"version = \"1.2\"\n");
        fs::set_permissions(paths.user_config_path(), fs::Permissions::from_mode(0o644))
            .expect("fixture permissions widen");

        assert!(matches!(
            paths.read_user_config(256 * 1024),
            Err(RuntimeError::InsecureUserConfig)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn user_config_rejects_symbolic_and_hard_links() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let (_temporary, paths) = paths();
        let external = paths.state_dir().join("external.toml");
        fs::write(&external, b"version = \"1.2\"\n").expect("external fixture writes");
        fs::set_permissions(&external, fs::Permissions::from_mode(0o600))
            .expect("external fixture becomes private");
        symlink(&external, paths.user_config_path()).expect("symbolic link creates");
        assert!(matches!(
            paths.read_user_config(256 * 1024),
            Err(RuntimeError::InsecureUserConfig)
        ));

        fs::remove_file(paths.user_config_path()).expect("symbolic link removes");
        fs::hard_link(&external, paths.user_config_path()).expect("hard link creates");
        assert!(matches!(
            paths.read_user_config(256 * 1024),
            Err(RuntimeError::InsecureUserConfig)
        ));
    }

    #[test]
    fn user_config_rejects_named_file_swap_during_read() {
        let (_temporary, paths) = paths();
        write_private_user_config(&paths, b"version = \"1.2\"\n");
        let original = paths.state_dir().join("config.original.toml");

        let result = paths.read_user_config_with_check(256 * 1024, || {
            fs::rename(paths.user_config_path(), &original).map_err(RuntimeError::Io)?;
            write_private_user_config(&paths, b"version = \"1.2\"\n[storage]\n");
            Ok(())
        });

        assert!(matches!(result, Err(RuntimeError::InsecureUserConfig)));
    }

    #[cfg(windows)]
    #[test]
    fn user_config_rejects_reparse_points() {
        use std::os::windows::fs::symlink_file;

        let (_temporary, paths) = paths();
        let external = paths.state_dir().join("external.toml");
        write_private_user_config(&paths, b"version = \"1.2\"\n");
        fs::rename(paths.user_config_path(), &external).expect("fixture moves");
        if let Err(error) = symlink_file(&external, paths.user_config_path()) {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            return;
        }

        assert!(matches!(
            paths.read_user_config(256 * 1024),
            Err(RuntimeError::Io(_)) | Err(RuntimeError::InsecureUserConfig)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn private_output_policy_validates_the_open_regular_file() {
        let temporary = private_tempdir();
        let path = private_output_path(&temporary, "support.zip");
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows::Win32::Storage::FileSystem::{
                FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
            };
            options
                .access_mode((FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC).0)
                .share_mode(0);
        }
        let mut file = options.open(&path).expect("output file creates");

        RuntimePaths::secure_private_output_file(&mut file).expect("output policy applies");

        verify_private_windows_file_dacl(&file, PrivateScope::Account)
            .expect("output account DACL verifies through its handle");
    }

    #[cfg(windows)]
    fn fake_windows_system_root() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let system_root = temporary.path().join("Windows");
        fs::create_dir_all(system_root.join("System32")).expect("fake system directory creates");
        (temporary, system_root)
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_system_executable_is_canonical_regular_and_nonempty() {
        let (_temporary, system_root) = fake_windows_system_root();
        let executable = system_root.join("System32").join("schtasks.exe");
        fs::write(&executable, b"fixture executable").expect("fixture executable writes");

        let resolved =
            trusted_windows_system_executable_in(&system_root, Path::new("System32/schtasks.exe"))
                .expect("trusted executable resolves");

        assert_eq!(
            resolved,
            fs::canonicalize(executable).expect("fixture executable canonicalizes")
        );
        assert!(resolved.is_absolute());
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_system_executable_rejects_untrusted_relative_paths() {
        let (_temporary, system_root) = fake_windows_system_root();
        let absolute = system_root.join("System32").join("schtasks.exe");

        for candidate in [
            Path::new(""),
            Path::new("../schtasks.exe"),
            Path::new("System32/../schtasks.exe"),
            Path::new("./System32/schtasks.exe"),
            Path::new(r"\System32\schtasks.exe"),
            Path::new(r"C:System32\schtasks.exe"),
            absolute.as_path(),
        ] {
            assert!(matches!(
                trusted_windows_system_executable_in(&system_root, candidate),
                Err(RuntimeError::WindowsSystemExecutablePolicy(_))
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_system_executable_rejects_invalid_roots_and_files() {
        let (_temporary, system_root) = fake_windows_system_root();
        let executable = system_root.join("System32").join("schtasks.exe");
        fs::write(&executable, []).expect("empty executable fixture writes");

        for invalid_root in [
            Path::new("relative/Windows"),
            Path::new(r"\\server\share\Windows"),
            Path::new(r"\\?\C:\Windows"),
            Path::new(r"C:\Windows\.."),
        ] {
            assert!(matches!(
                trusted_windows_system_executable_in(
                    invalid_root,
                    Path::new("System32/schtasks.exe")
                ),
                Err(RuntimeError::WindowsSystemExecutablePolicy(_))
            ));
        }
        assert!(matches!(
            trusted_windows_system_executable_in(&system_root, Path::new("System32/schtasks.exe")),
            Err(RuntimeError::WindowsSystemExecutablePolicy(_))
        ));
        assert!(matches!(
            trusted_windows_system_executable_in(&system_root, Path::new("System32")),
            Err(RuntimeError::WindowsSystemExecutablePolicy(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_system_executable_rejects_reparse_candidates() {
        use std::os::windows::fs::symlink_file;

        let (_temporary, system_root) = fake_windows_system_root();
        let outside = system_root
            .parent()
            .expect("fake system root has a parent")
            .join("outside.exe");
        fs::write(&outside, b"outside executable").expect("outside fixture writes");
        let candidate = system_root.join("System32").join("schtasks.exe");
        match symlink_file(&outside, &candidate) {
            Ok(()) => assert!(matches!(
                trusted_windows_system_executable_in(
                    &system_root,
                    Path::new("System32/schtasks.exe")
                ),
                Err(RuntimeError::WindowsSystemExecutablePolicy(_))
            )),
            Err(source) if source.kind() == io::ErrorKind::PermissionDenied => {}
            Err(source) => panic!("reparse fixture creation failed: {source}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn trusted_windows_system_executable_resolves_required_host_tools() {
        for relative_path in [
            Path::new("explorer.exe"),
            Path::new(r"System32\schtasks.exe"),
            Path::new(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
        ] {
            let resolved = trusted_windows_system_executable(relative_path)
                .expect("required Windows system executable resolves");
            assert!(resolved.is_absolute());
            let metadata = fs::symlink_metadata(resolved).expect("resolved executable exists");
            assert!(metadata.file_type().is_file());
            assert!(metadata.len() > 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_output_policy_rejects_hard_linked_files() {
        let temporary = private_tempdir();
        let path = private_output_path(&temporary, "support.zip");
        let alias = temporary.path().join("support-alias.zip");
        let output = PrivateOutputFile::create(&path).expect("private output creates");
        fs::hard_link(&path, &alias).expect("hard link creates");

        assert!(matches!(
            output.commit(),
            Err(RuntimeError::PrivateOutputSecurityPolicy(Some(source)))
                if source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn private_output_transaction_refuses_overwrite() {
        let temporary = private_tempdir();
        let path = private_output_path(&temporary, "support.zip");
        fs::write(&path, b"existing").expect("existing output writes");

        let result = match PrivateOutputFile::create(&path) {
            Ok(output) => output.commit(),
            Err(error) => Err(error),
        };
        let error = result.expect_err("overwrite is refused");

        assert!(matches!(
            error,
            RuntimeError::Io(source) if source.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(path).expect("existing output reads"), b"existing");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn private_output_uses_the_descriptor_bound_macos_boundary() {
        let temporary = private_tempdir();
        let parent = fs::canonicalize(temporary.path()).expect("temporary path canonicalizes");
        let path = parent.join("support.zip");

        PrivateOutputFile::preflight().expect("macOS private output preflight succeeds");
        let mut output = PrivateOutputFile::create(&path).expect("macOS private output creates");
        output.write_all(b"private").expect("private output writes");
        output.commit().expect("private output commits durably");

        assert_eq!(fs::read(path).expect("private output reads"), b"private");
    }

    #[test]
    fn discovery_round_trip_is_checked_namespaced_and_read_only() {
        let (_temporary, paths) = paths();
        let nonce = [7; 16];
        let endpoint = paths.endpoint(nonce).expect("endpoint derives");
        let record = DiscoveryRecord::new(&paths, std::process::id(), &endpoint, nonce)
            .expect("record validates");

        paths.publish(&record).expect("record publishes");

        let discovered = paths.discover().expect("record discovers");
        assert_eq!(discovered, record);
        assert_eq!(
            discovered.endpoint(&paths).expect("endpoint derives"),
            endpoint
        );
        assert_eq!(record.endpoint_id(), paths.endpoint_id(nonce));
    }

    #[test]
    fn web_discovery_round_trip_is_bounded_private_and_instance_exact() {
        let (_temporary, paths) = paths();
        let instance_nonce = [7; 16];
        let control_token = [9; 32];
        let record = WebDiscoveryRecord::new(
            std::process::id(),
            WEB_UI_PORT,
            instance_nonce,
            control_token,
        )
        .expect("Web UI record validates");

        paths.publish_web(&record).expect("Web UI record publishes");
        let discovered = paths.discover_web().expect("Web UI record discovers");

        assert_eq!(discovered, record);
        assert_eq!(discovered.port(), WEB_UI_PORT);
        assert_eq!(discovered.instance_nonce(), instance_nonce);
        assert!(!format!("{discovered:?}").contains(discovered.control_token()));
        paths
            .remove_web_discovery_if_matches([8; 16])
            .expect("foreign cleanup is ignored");
        assert!(paths.web_discovery_path().exists());
        paths
            .remove_web_discovery_if_matches(instance_nonce)
            .expect("matching cleanup succeeds");
        assert!(!paths.web_discovery_path().exists());
    }

    #[test]
    fn web_discovery_rejects_unknown_fields_and_non_reserved_ports() {
        let (_temporary, paths) = paths();
        let record = WebDiscoveryRecord::new(std::process::id(), WEB_UI_PORT, [1; 16], [2; 32])
            .expect("Web UI record validates");
        paths.publish_web(&record).expect("Web UI record publishes");
        let mut value =
            serde_json::to_value(&record).expect("Web UI record serializes for tampering");
        value
            .as_object_mut()
            .expect("record is an object")
            .insert("extra".to_owned(), serde_json::json!(true));
        fs::write(
            paths.web_discovery_path(),
            serde_json::to_vec(&value).expect("tampered record serializes"),
        )
        .expect("tampered record writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                paths.web_discovery_path(),
                fs::Permissions::from_mode(0o600),
            )
            .expect("tampered record remains private");
        }
        assert!(matches!(
            paths.discover_web(),
            Err(RuntimeError::DeserializeDiscovery(_))
        ));
        assert!(matches!(
            WebDiscoveryRecord::new(std::process::id(), WEB_UI_PORT + 1, [1; 16], [2; 32]),
            Err(RuntimeError::InvalidDiscovery)
        ));
    }

    #[test]
    fn client_validation_never_creates_directories() {
        let temporary = private_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("paths are valid");

        assert!(paths.client_directories_absent().expect("absence checks"));
        assert!(matches!(paths.validate_client(), Err(RuntimeError::Io(_))));
        assert!(!paths.state_dir().exists());
        assert!(!paths.runtime_dir().exists());
    }

    #[test]
    fn owner_purge_removes_nested_runtime_and_empty_application_root() {
        let temporary = private_tempdir();
        let vendor = temporary.path().join("vendor");
        let application = vendor.join("rootlight");
        let state = application.join("data");
        let runtime = state.join("runtime");
        fs::create_dir_all(&application).expect("application parent creates");
        let paths = RuntimePaths::new(state, runtime).expect("paths are valid");
        paths.prepare_owner().expect("private directories prepare");
        fs::write(paths.state_dir().join("catalog.db"), b"catalog").expect("owned state writes");
        fs::write(paths.runtime_dir().join("daemon.json"), b"runtime")
            .expect("owned runtime writes");

        paths.purge_owner().expect("owner data purges");

        assert!(!application.exists());
        assert!(vendor.is_dir());
    }

    #[test]
    fn owner_purge_removes_separate_private_roots() {
        let temporary = private_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("session").join("rootlight"),
        )
        .expect("paths are valid");
        paths.prepare_owner().expect("private directories prepare");
        fs::write(paths.state_dir().join("catalog.db"), b"catalog").expect("owned state writes");
        fs::write(paths.runtime_dir().join("daemon.json"), b"runtime")
            .expect("owned runtime writes");

        paths.purge_owner().expect("owner data purges");

        assert!(!paths.state_dir().exists());
        assert!(!paths.runtime_dir().exists());
    }

    #[test]
    fn owner_purge_rejects_a_hostile_root_before_partial_cleanup() {
        let temporary = private_tempdir();
        let state = temporary.path().join("state");
        let runtime = temporary.path().join("runtime");
        fs::write(&state, b"foreign").expect("hostile state writes");
        prepare_private_directory(&runtime, PrivateScope::Session)
            .expect("runtime directory prepares");
        fs::write(runtime.join("sentinel"), b"preserve").expect("runtime sentinel writes");
        let paths = RuntimePaths::new(state.clone(), runtime.clone()).expect("paths are valid");

        assert!(matches!(
            paths.purge_owner(),
            Err(RuntimeError::InsecureDirectory)
        ));
        assert!(state.is_file());
        assert!(runtime.join("sentinel").is_file());
    }

    #[test]
    fn client_directory_absence_classifies_valid_partial_setup() {
        let temporary = private_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("paths are valid");
        prepare_private_directory(paths.state_dir(), PrivateScope::Account)
            .expect("partial state is private");

        assert!(matches!(
            paths.client_directories_absent(),
            Err(RuntimeError::OwnerSetupIncomplete)
        ));
        assert!(!paths.runtime_dir().exists());
    }

    #[test]
    fn owner_setup_completes_valid_partial_state() {
        let temporary = private_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("paths are valid");
        prepare_private_directory(paths.state_dir(), PrivateScope::Account)
            .expect("partial state is private");

        paths
            .complete_owner_setup()
            .expect("missing runtime directory is secured");

        paths.validate_client().expect("completed setup validates");
    }

    #[test]
    fn client_directory_absence_rejects_insecure_partial_setup() {
        let temporary = private_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("paths are valid");
        fs::write(paths.state_dir(), b"not a directory").expect("hostile artifact writes");

        assert!(matches!(
            paths.client_directories_absent(),
            Err(RuntimeError::InsecureDirectory)
        ));
        assert!(!paths.runtime_dir().exists());
    }

    #[test]
    fn launch_lock_is_exclusive_and_reuses_private_artifact() {
        let (_temporary, paths) = paths();
        let first = paths.acquire_launch_lock().expect("first lock acquires");
        assert!(matches!(
            paths.acquire_launch_lock(),
            Err(RuntimeError::LaunchBusy)
        ));
        drop(first);

        let second = paths.acquire_launch_lock().expect("persistent lock reuses");
        drop(second);
        assert!(paths.launch_lock_path().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn launch_lock_refuses_links_and_public_artifacts() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let (_temporary, paths) = paths();
        let target = paths.runtime_dir().join("target.lock");
        fs::write(&target, b"").expect("target writes");
        symlink(&target, paths.launch_lock_path()).expect("link creates");
        assert!(matches!(
            paths.acquire_launch_lock(),
            Err(RuntimeError::Io(_))
        ));
        fs::remove_file(paths.launch_lock_path()).expect("link removes");
        fs::write(paths.launch_lock_path(), b"").expect("lock fixture writes");
        fs::set_permissions(paths.launch_lock_path(), fs::Permissions::from_mode(0o644))
            .expect("fixture becomes public");
        assert!(matches!(
            paths.acquire_launch_lock(),
            Err(RuntimeError::InsecureLockFile)
        ));
    }

    #[test]
    fn discovery_rejects_unknown_fields_endpoint_substitution_and_links() {
        let (_temporary, paths) = paths();
        fs::write(
            paths.discovery_path(),
            r#"{"schema_version":2,"pid":1,"endpoint_id":"invalid","instance_nonce":"00000000000000000000000000000000","protocol_major":1,"protocol_minor":1,"extra":true}"#,
        )
        .expect("fixture writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            // Reach decoder validation without weakening the discovery metadata policy.
            fs::set_permissions(paths.discovery_path(), fs::Permissions::from_mode(0o600))
                .expect("fixture becomes private");
        }
        assert!(matches!(
            paths.discover(),
            Err(RuntimeError::DeserializeDiscovery(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = paths.runtime_dir().join("target.json");
            fs::write(&target, b"{}").expect("target writes");
            let _ = fs::remove_file(paths.discovery_path());
            symlink(target, paths.discovery_path()).expect("link creates");
            assert!(matches!(paths.discover(), Err(RuntimeError::Io(_))));
        }
    }

    #[cfg(unix)]
    #[test]
    fn discovery_rejects_a_fifo_without_blocking() {
        use nix::{sys::stat::Mode, unistd::mkfifo};

        let (_temporary, paths) = paths();
        mkfifo(&paths.discovery_path(), Mode::S_IRUSR | Mode::S_IWUSR)
            .expect("FIFO fixture creates");

        assert!(matches!(
            paths.discover(),
            Err(RuntimeError::InvalidDiscovery)
        ));
    }

    #[test]
    fn discovery_allows_negotiation_with_future_minor_and_rejects_obsolete_minor() {
        let (_temporary, paths) = paths();
        let nonce = [5; 16];
        let endpoint = paths.endpoint(nonce).expect("endpoint derives");
        let mut future = DiscoveryRecord::new(&paths, std::process::id(), &endpoint, nonce)
            .expect("record validates");
        future.protocol_minor = PROTOCOL_MINOR.saturating_add(1);
        paths.publish(&future).expect("future minor publishes");
        assert_eq!(
            paths.discover().expect("future minor is negotiable"),
            future
        );

        future.protocol_minor = MINIMUM_PROTOCOL_MINOR.saturating_sub(1);
        assert!(matches!(
            paths.publish(&future),
            Err(RuntimeError::InvalidDiscovery)
        ));
    }

    #[test]
    fn cleanup_never_removes_a_replaced_record() {
        let (_temporary, paths) = paths();
        let first_nonce = [1; 16];
        let second_nonce = [2; 16];
        let second_endpoint = paths.endpoint(second_nonce).expect("endpoint derives");
        let second =
            DiscoveryRecord::new(&paths, std::process::id(), &second_endpoint, second_nonce)
                .expect("record validates");
        paths.publish(&second).expect("record publishes");

        paths
            .remove_discovery_if_matches(first_nonce)
            .expect("cleanup succeeds");

        assert_eq!(paths.discover().expect("replacement remains"), second);
    }

    #[cfg(unix)]
    #[test]
    fn stale_cleanup_refuses_regular_files_and_links() {
        use std::os::unix::fs::symlink;

        let (_temporary, paths) = paths();
        let nonce = [4; 16];
        let endpoint_path = paths.runtime_dir().join(paths.endpoint_id(nonce));
        fs::write(&endpoint_path, b"not a socket").expect("regular file writes");
        assert!(matches!(
            paths.remove_stale_endpoint(nonce),
            Err(RuntimeError::InsecureEndpointArtifact)
        ));
        fs::remove_file(&endpoint_path).expect("regular file removes");
        symlink(paths.runtime_dir(), &endpoint_path).expect("link creates");
        assert!(matches!(
            paths.remove_stale_endpoint(nonce),
            Err(RuntimeError::InsecureEndpointArtifact)
        ));
    }
}
