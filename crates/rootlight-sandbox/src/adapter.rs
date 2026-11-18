//! Auditable native deep-adapter process isolation and capability evidence.
//!
//! A live report belongs to the exact process that was created, assigned to
//! its platform containment scope, verified, and started. A separate
//! conservative probe can verify pre-execution setup on Windows, but never
//! claims runtime-only controls.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use crate::{ProcessCommand, ProcessError, platform};

mod tool_bundle;
#[cfg(windows)]
pub(crate) use tool_bundle::NODE_LOADER_ARGUMENTS;
pub use tool_bundle::{
    AdapterToolBundle, AdapterToolMember, AdapterToolMemberRole, MAX_ADAPTER_TOOL_BUNDLE_BYTES,
    MAX_ADAPTER_TOOL_MEMBERS,
};

/// Hard byte ceiling for an executable admitted to native adapter isolation.
pub const MAX_ADAPTER_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;

const EXECUTABLE_COPY_BUFFER_BYTES: usize = 64 * 1024;

/// Expected BLAKE3 identity of one host-authorized adapter executable.
///
/// This value binds staging to exact bytes but does not authorize those bytes.
/// Callers must obtain it from a trusted negotiation or a fixed first-party
/// companion boundary; hashing a caller-selected executable is insufficient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterExecutableDigest([u8; blake3::OUT_LEN]);

impl AdapterExecutableDigest {
    /// Creates an executable identity from canonical BLAKE3 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; blake3::OUT_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; blake3::OUT_LEN] {
        self.0
    }
}

/// Opaque proof that native staging authenticated one executable.
///
/// Values are created only after the executable has been copied and hashed
/// from a securely opened source handle. Callers can carry this proof across
/// the in-process dispatch boundary but cannot construct it from arbitrary
/// digest bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedAdapterExecutable(AdapterExecutableDigest);

impl AuthenticatedAdapterExecutable {
    /// Returns the authenticated executable identity as canonical BLAKE3 bytes.
    #[must_use]
    pub const fn digest_bytes(self) -> [u8; blake3::OUT_LEN] {
        self.0.as_bytes()
    }
}

/// Authenticated dispatch state returned by a native isolation launcher.
///
/// The executable digest is bound to the bytes copied from the securely
/// opened source handle during staging. On macOS, preserving it in this typed
/// state avoids reopening the deliberately unlinked executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedAdapterEntry {
    arguments: Vec<OsString>,
    executable: AuthenticatedAdapterExecutable,
}

impl IsolatedAdapterEntry {
    #[cfg(target_os = "macos")]
    pub(crate) fn new(
        arguments: Vec<OsString>,
        executable_digest: AdapterExecutableDigest,
    ) -> Self {
        Self {
            arguments,
            executable: AuthenticatedAdapterExecutable(executable_digest),
        }
    }

    /// Returns proof of the exact executable bytes admitted to staging.
    #[must_use]
    pub const fn authenticated_executable(&self) -> AuthenticatedAdapterExecutable {
        self.executable
    }

    /// Consumes the entry and returns the verified adapter arguments.
    #[must_use]
    pub fn into_arguments(self) -> Vec<OsString> {
        self.arguments
    }
}

/// Required isolation control for a deep adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterControl {
    /// Source enters through bounded standard input without repository paths.
    FilesystemView,
    /// Rootlight grants no temporary storage, establishing a zero-byte ceiling.
    TemporaryDirectory,
    /// DNS and network endpoint creation are denied.
    NetworkEgress,
    /// The adapter cannot create an unowned descendant.
    ProcessCreation,
    /// The operating system enforces a hard aggregate memory ceiling.
    Memory,
    /// The operating system enforces a hard aggregate CPU-time ceiling.
    Cpu,
    /// Process creation inherits only the three explicit standard handles.
    Handles,
    /// Dynamic-library search excludes ambient attacker-controlled locations.
    DynamicLibrarySearch,
    /// Every descendant terminates when the owning host scope closes.
    DescendantCleanup,
}

/// Native mechanism contributing to one isolation control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterIsolationMechanism {
    /// Approved inputs are staged with an AppContainer read-only ACL.
    StagedInputAppContainerAcl,
    /// Adapter source crosses only a bounded standard-input pipe.
    SourceViaBoundedStdin,
    /// Repository and user-home paths are withheld from the child contract.
    RepositoryPathsWithheld,
    /// The AppContainer token cannot access the current user's profile.
    UserProfileDenied,
    /// The staged executable is immutable to the AppContainer token.
    StagedExecutableAppContainerAcl,
    /// The operation-owned staged executable is immutable to the adapter.
    OperationOwnedImmutableExecutable,
    /// A writable temporary directory has a private AppContainer ACL.
    PrivateTemporaryDirectoryAcl,
    /// Temporary writes are denied, establishing a hard zero-byte ceiling.
    TemporaryStorageDenied,
    /// The ephemeral AppContainer profile is deleted before user code runs.
    AppContainerProfileStorageRemoved,
    /// A hard temporary-storage byte ceiling is enforced.
    HardTemporaryByteLimit,
    /// The process is an AppContainer with no network capabilities.
    AppContainerWithoutNetworkCapabilities,
    /// A Job Object permits only the initial adapter process.
    JobActiveProcessLimit,
    /// A Job Object enforces aggregate committed memory.
    JobMemoryLimit,
    /// A Job Object enforces aggregate user-mode CPU time.
    JobCpuTimeLimit,
    /// Process creation inherits exactly the three explicit standard handles.
    InheritedHandleAllowlist,
    /// The total number of handles opened at runtime has a hard ceiling.
    RuntimeHandleCountLimit,
    /// Process-creation mitigations reject remote and low-integrity images.
    ImageLoadMitigations,
    /// The child starts in an empty host-owned read-only directory.
    ControlledReadOnlyCurrentDirectory,
    /// The current directory is absent from dynamic-library search.
    CurrentDirectoryDllExclusion,
    /// Closing the owning Job Object terminates every assigned process.
    KillOnCloseJob,
    /// Linux Landlock confines filesystem access to reviewed read-only paths.
    LandlockReadOnlyView,
    /// macOS Seatbelt confines filesystem access to reviewed read-only paths.
    SeatbeltReadOnlyView,
    /// The native filesystem policy grants no writable path.
    NativeFilesystemWritesDenied,
    /// Linux seccomp denies creation and use of network endpoints.
    SeccompNetworkDenied,
    /// macOS Seatbelt denies all network operations.
    SeatbeltNetworkDenied,
    /// Linux seccomp denies process and thread creation.
    SeccompProcessCreationDenied,
    /// macOS Seatbelt denies process forking.
    SeatbeltProcessCreationDenied,
    /// The process address-space resource limit is set before adapter entry.
    AddressSpaceRlimit,
    /// Darwin enforces a fatal physical-footprint ledger on the final process image.
    JetsamPhysicalFootprintLimit,
    /// The process CPU-time resource limit is set before adapter entry.
    CpuTimeRlimit,
    /// The open-file-descriptor resource limit is set before adapter entry.
    FileDescriptorRlimit,
    /// Only standard input, output, and diagnostics are inherited.
    StandardIoDescriptorAllowlist,
    /// The child starts with an empty environment and a reviewed loader view.
    SecureLoaderEnvironment,
    /// A dedicated process group is killed and reaped by the owning host.
    ProcessGroupCleanup,
}

/// Native platform family that produced exact-process isolation evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdapterIsolationPlatform {
    /// Linux Landlock, seccomp, rlimit, and process-group backend.
    Linux,
    /// macOS Seatbelt, fatal footprint ledger, rlimit, and process-group backend.
    MacOs,
    /// Windows AppContainer and Job Object backend.
    Windows,
}

/// Observed status of one native mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterMechanismEvidence {
    mechanism: AdapterIsolationMechanism,
    enforced: bool,
    reason_code: &'static str,
}

impl AdapterMechanismEvidence {
    /// Returns the native mechanism being reported.
    #[must_use]
    pub const fn mechanism(self) -> AdapterIsolationMechanism {
        self.mechanism
    }

    /// Returns whether native setup succeeded for the probed process.
    #[must_use]
    pub const fn is_enforced(self) -> bool {
        self.enforced
    }

    /// Returns a stable source-free reason for the status.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        self.reason_code
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
    pub(crate) const fn enforced(
        mechanism: AdapterIsolationMechanism,
        reason_code: &'static str,
    ) -> Self {
        Self {
            mechanism,
            enforced: true,
            reason_code,
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) const fn unavailable(
        mechanism: AdapterIsolationMechanism,
        reason_code: &'static str,
    ) -> Self {
        Self {
            mechanism,
            enforced: false,
            reason_code,
        }
    }
}

/// Composite enforcement status for one required control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterControlEvidence {
    control: AdapterControl,
    enforced: bool,
    reason_code: &'static str,
}

impl AdapterControlEvidence {
    /// Returns the required control being reported.
    #[must_use]
    pub const fn control(self) -> AdapterControl {
        self.control
    }

    /// Returns whether every mechanism required by the control is enforced.
    #[must_use]
    pub const fn is_enforced(self) -> bool {
        self.enforced
    }

    /// Returns a stable source-free reason for the composite status.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        self.reason_code
    }
}

/// Native-isolation evidence for a probe or an exact live adapter process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterIsolationReport {
    platform: AdapterIsolationPlatform,
    mechanisms: Vec<AdapterMechanismEvidence>,
}

impl AdapterIsolationReport {
    /// Returns the native platform family for the exact live process.
    #[must_use]
    pub const fn platform(&self) -> AdapterIsolationPlatform {
        self.platform
    }

    /// Returns evidence for every independently audited native mechanism.
    #[must_use]
    pub fn mechanisms(&self) -> &[AdapterMechanismEvidence] {
        &self.mechanisms
    }

    /// Returns evidence for one required composite control.
    #[must_use]
    pub fn control(&self, control: AdapterControl) -> AdapterControlEvidence {
        let required = required_mechanisms(self.platform, control);
        let enforced = required.iter().all(|required_mechanism| {
            self.mechanisms
                .iter()
                .any(|evidence| evidence.mechanism == *required_mechanism && evidence.enforced)
        });
        AdapterControlEvidence {
            control,
            enforced,
            reason_code: if enforced {
                "all_required_native_mechanisms_enforced"
            } else {
                unavailable_reason(control)
            },
        }
    }

    /// Returns whether all nine controls in the narrowed process contract hold.
    ///
    /// Independently reported properties outside that contract, such as a
    /// runtime handle-count quota, remain unavailable and must not be inferred
    /// from this result.
    #[must_use]
    pub fn permits_deep_adapter(&self) -> bool {
        required_controls()
            .iter()
            .all(|control| self.control(*control).is_enforced())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn windows_isolated_process() -> Self {
        use AdapterIsolationMechanism::{
            AppContainerProfileStorageRemoved, AppContainerWithoutNetworkCapabilities,
            ControlledReadOnlyCurrentDirectory, CurrentDirectoryDllExclusion,
            HardTemporaryByteLimit, ImageLoadMitigations, InheritedHandleAllowlist,
            JobActiveProcessLimit, JobCpuTimeLimit, JobMemoryLimit, KillOnCloseJob,
            PrivateTemporaryDirectoryAcl, RepositoryPathsWithheld, RuntimeHandleCountLimit,
            SourceViaBoundedStdin, StagedExecutableAppContainerAcl, StagedInputAppContainerAcl,
            TemporaryStorageDenied, UserProfileDenied,
        };

        Self {
            platform: AdapterIsolationPlatform::Windows,
            mechanisms: vec![
                AdapterMechanismEvidence::unavailable(
                    StagedInputAppContainerAcl,
                    "source_files_are_not_exposed_to_the_adapter",
                ),
                AdapterMechanismEvidence::enforced(
                    SourceViaBoundedStdin,
                    "source_crosses_quota_limited_anonymous_pipe",
                ),
                AdapterMechanismEvidence::enforced(
                    RepositoryPathsWithheld,
                    "command_contract_has_no_source_or_repository_path",
                ),
                AdapterMechanismEvidence::enforced(
                    UserProfileDenied,
                    "verified_appcontainer_token_and_empty_environment",
                ),
                AdapterMechanismEvidence::enforced(
                    StagedExecutableAppContainerAcl,
                    "private_runtime_copy_is_appcontainer_read_execute_only",
                ),
                AdapterMechanismEvidence::unavailable(
                    PrivateTemporaryDirectoryAcl,
                    "zero_write_profile_has_no_temporary_directory",
                ),
                AdapterMechanismEvidence::enforced(
                    TemporaryStorageDenied,
                    "no_writable_path_or_temporary_environment_is_granted",
                ),
                AdapterMechanismEvidence::enforced(
                    AppContainerProfileStorageRemoved,
                    "ephemeral_profile_deleted_before_primary_thread_resume",
                ),
                AdapterMechanismEvidence::enforced(
                    HardTemporaryByteLimit,
                    "zero_write_profile_has_zero_byte_limit",
                ),
                AdapterMechanismEvidence::enforced(
                    AppContainerWithoutNetworkCapabilities,
                    "security_capabilities_attribute_has_zero_capabilities",
                ),
                AdapterMechanismEvidence::enforced(
                    JobActiveProcessLimit,
                    "job_active_process_limit_is_one",
                ),
                AdapterMechanismEvidence::enforced(JobMemoryLimit, "job_memory_limit_configured"),
                AdapterMechanismEvidence::enforced(
                    JobCpuTimeLimit,
                    "job_cpu_time_limit_configured",
                ),
                AdapterMechanismEvidence::enforced(
                    InheritedHandleAllowlist,
                    "process_handle_list_contains_three_standard_handles",
                ),
                AdapterMechanismEvidence::unavailable(
                    RuntimeHandleCountLimit,
                    "windows_job_has_no_runtime_handle_count_limit",
                ),
                AdapterMechanismEvidence::enforced(
                    ImageLoadMitigations,
                    "remote_and_low_integrity_images_denied_and_system32_preferred",
                ),
                AdapterMechanismEvidence::unavailable(
                    CurrentDirectoryDllExclusion,
                    "windows_loader_still_considers_the_controlled_current_directory",
                ),
                AdapterMechanismEvidence::enforced(
                    ControlledReadOnlyCurrentDirectory,
                    "current_directory_is_private_empty_and_appcontainer_read_only",
                ),
                AdapterMechanismEvidence::enforced(KillOnCloseJob, "job_kill_on_close_configured"),
            ],
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn windows_suspended_probe() -> Self {
        use AdapterIsolationMechanism::{
            AppContainerProfileStorageRemoved, ControlledReadOnlyCurrentDirectory,
            HardTemporaryByteLimit, RepositoryPathsWithheld, SourceViaBoundedStdin,
            StagedExecutableAppContainerAcl, TemporaryStorageDenied, UserProfileDenied,
        };

        let mut report = Self::windows_isolated_process();
        for evidence in &mut report.mechanisms {
            if matches!(
                evidence.mechanism,
                SourceViaBoundedStdin
                    | RepositoryPathsWithheld
                    | UserProfileDenied
                    | StagedExecutableAppContainerAcl
                    | TemporaryStorageDenied
                    | AppContainerProfileStorageRemoved
                    | HardTemporaryByteLimit
                    | ControlledReadOnlyCurrentDirectory
            ) {
                evidence.enforced = false;
                evidence.reason_code = "suspended_probe_does_not_establish_runtime_contract";
            }
        }
        report
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn linux_isolated_process() -> Self {
        use AdapterIsolationMechanism::{
            AddressSpaceRlimit, CpuTimeRlimit, FileDescriptorRlimit, LandlockReadOnlyView,
            NativeFilesystemWritesDenied, OperationOwnedImmutableExecutable, ProcessGroupCleanup,
            RepositoryPathsWithheld, SeccompNetworkDenied, SeccompProcessCreationDenied,
            SecureLoaderEnvironment, SourceViaBoundedStdin, StandardIoDescriptorAllowlist,
        };

        Self {
            platform: AdapterIsolationPlatform::Linux,
            mechanisms: vec![
                AdapterMechanismEvidence::enforced(
                    SourceViaBoundedStdin,
                    "source_crosses_quota_limited_anonymous_pipe",
                ),
                AdapterMechanismEvidence::enforced(
                    RepositoryPathsWithheld,
                    "command_contract_has_no_source_or_repository_path",
                ),
                AdapterMechanismEvidence::enforced(
                    OperationOwnedImmutableExecutable,
                    "operation_owned_executable_is_immutable",
                ),
                AdapterMechanismEvidence::enforced(
                    LandlockReadOnlyView,
                    "landlock_v3_read_only_allowlist_is_fully_enforced",
                ),
                AdapterMechanismEvidence::enforced(
                    NativeFilesystemWritesDenied,
                    "landlock_handles_all_filesystem_write_rights",
                ),
                AdapterMechanismEvidence::enforced(
                    SeccompNetworkDenied,
                    "seccomp_allowlist_excludes_network_endpoint_syscalls",
                ),
                AdapterMechanismEvidence::enforced(
                    SeccompProcessCreationDenied,
                    "seccomp_allowlist_excludes_process_creation_syscalls",
                ),
                AdapterMechanismEvidence::enforced(
                    AddressSpaceRlimit,
                    "address_space_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    CpuTimeRlimit,
                    "cpu_time_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    FileDescriptorRlimit,
                    "open_descriptor_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    StandardIoDescriptorAllowlist,
                    "only_three_standard_descriptors_are_inherited",
                ),
                AdapterMechanismEvidence::enforced(
                    SecureLoaderEnvironment,
                    "empty_environment_and_landlock_loader_allowlist",
                ),
                AdapterMechanismEvidence::enforced(
                    ProcessGroupCleanup,
                    "dedicated_session_is_killed_and_reaped_by_owner",
                ),
            ],
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn macos_isolated_process() -> Self {
        use AdapterIsolationMechanism::{
            CpuTimeRlimit, FileDescriptorRlimit, JetsamPhysicalFootprintLimit,
            NativeFilesystemWritesDenied, OperationOwnedImmutableExecutable, ProcessGroupCleanup,
            RepositoryPathsWithheld, SeatbeltNetworkDenied, SeatbeltProcessCreationDenied,
            SeatbeltReadOnlyView, SecureLoaderEnvironment, SourceViaBoundedStdin,
            StandardIoDescriptorAllowlist,
        };

        Self {
            platform: AdapterIsolationPlatform::MacOs,
            mechanisms: vec![
                AdapterMechanismEvidence::enforced(
                    SourceViaBoundedStdin,
                    "source_crosses_quota_limited_anonymous_pipe",
                ),
                AdapterMechanismEvidence::enforced(
                    RepositoryPathsWithheld,
                    "command_contract_has_no_source_or_repository_path",
                ),
                AdapterMechanismEvidence::enforced(
                    OperationOwnedImmutableExecutable,
                    "operation_owned_executable_is_unlinked_before_adapter_dispatch",
                ),
                AdapterMechanismEvidence::enforced(
                    SeatbeltReadOnlyView,
                    "seatbelt_default_deny_read_only_profile_is_active",
                ),
                AdapterMechanismEvidence::enforced(
                    NativeFilesystemWritesDenied,
                    "seatbelt_profile_grants_no_filesystem_write_operation",
                ),
                AdapterMechanismEvidence::enforced(
                    SeatbeltNetworkDenied,
                    "seatbelt_profile_grants_no_network_operation",
                ),
                AdapterMechanismEvidence::enforced(
                    SeatbeltProcessCreationDenied,
                    "seatbelt_profile_denies_process_fork",
                ),
                AdapterMechanismEvidence::enforced(
                    JetsamPhysicalFootprintLimit,
                    "fatal_physical_footprint_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    CpuTimeRlimit,
                    "cpu_time_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    FileDescriptorRlimit,
                    "open_descriptor_limit_configured_before_adapter_entry",
                ),
                AdapterMechanismEvidence::enforced(
                    StandardIoDescriptorAllowlist,
                    "only_three_standard_descriptors_are_inherited",
                ),
                AdapterMechanismEvidence::enforced(
                    SecureLoaderEnvironment,
                    "empty_environment_and_seatbelt_loader_allowlist",
                ),
                AdapterMechanismEvidence::enforced(
                    ProcessGroupCleanup,
                    "dedicated_process_group_is_killed_and_reaped_by_owner",
                ),
            ],
        }
    }
}

/// Host-selected Node heap behavior, independent of immutable tool identity.
///
/// The hard process memory boundary remains authoritative; an old-space cap
/// leaves capacity for Node, compiler zones, native buffers and other V8 spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterNodeHeapPolicy {
    /// Floor three quarters of the hard memory limit's whole mebibytes.
    ThreeQuarterOldSpace,
}

impl AdapterNodeHeapPolicy {
    /// Returns the effective V8 old-space cap from the actual sandbox limit.
    ///
    /// Tiny limits that round to zero preserve the uncapped invocation. Passing
    /// zero to V8 would select unlimited old space rather than a smaller budget.
    #[must_use]
    pub const fn old_space_limit_mib(self, limits: AdapterSandboxLimits) -> Option<usize> {
        match self {
            Self::ThreeQuarterOldSpace => {
                let whole_mib = limits.memory_limit_bytes() / (1024 * 1024);
                let limit = whole_mib - whole_mib.div_ceil(4);
                if limit == 0 { None } else { Some(limit) }
            }
        }
    }

    /// Returns the execution identity domain for an effective nonzero cap.
    ///
    /// Bind this domain and the exact numeric cap only when a flag is emitted;
    /// uncapped command and provider identities retain their previous bytes.
    #[must_use]
    pub const fn identity_domain(self) -> &'static [u8] {
        match self {
            Self::ThreeQuarterOldSpace => b"rootlight.adapter-node-heap/1\0",
        }
    }
}

/// Executable and bounded stream contract for one isolated adapter process.
#[derive(Debug, Clone)]
pub struct AdapterProcessCommand {
    pub(crate) program: PathBuf,
    pub(crate) arguments: Vec<OsString>,
    pub(crate) expected_executable_digest: Option<AdapterExecutableDigest>,
    pub(crate) tool_bundle: Option<AdapterToolBundle>,
    pub(crate) node_heap_policy: Option<AdapterNodeHeapPolicy>,
    pub(crate) input_limit: usize,
    pub(crate) output_limit: usize,
    pub(crate) diagnostic_limit: usize,
}

impl AdapterProcessCommand {
    /// Creates an adapter command with explicit nonzero stream quotas.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidInput`] when a stream quota is zero.
    pub fn new(
        program: impl Into<PathBuf>,
        input_limit: usize,
        output_limit: usize,
        diagnostic_limit: usize,
    ) -> Result<Self, ProcessError> {
        if input_limit == 0 || output_limit == 0 || diagnostic_limit == 0 {
            return Err(ProcessError::InvalidInput(
                "adapter stream limits must be nonzero".to_owned(),
            ));
        }
        Ok(Self {
            program: program.into(),
            arguments: Vec::new(),
            expected_executable_digest: None,
            tool_bundle: None,
            node_heap_policy: None,
            input_limit,
            output_limit,
            diagnostic_limit,
        })
    }

    /// Binds staging to an executable identity authorized by the host.
    ///
    /// The digest is an integrity check, not an authorization mechanism.
    /// Callers must not derive it from an executable selected by untrusted
    /// input.
    #[must_use]
    pub fn expected_executable_digest(mut self, digest: AdapterExecutableDigest) -> Self {
        self.expected_executable_digest = Some(digest);
        self
    }

    /// Attaches reviewed Node/driver/compiler inputs to the Windows launch.
    ///
    /// The command must already name and authenticate the bundle's exact Node
    /// source. The driver path is inserted internally before literal arguments;
    /// this does not relax [`Self::arg`]'s repository-path prohibition. Bundle
    /// fingerprints prove integrity, not host authorization to execute code.
    ///
    /// # Errors
    /// Returns [`ProcessError::InvalidInput`] for a mismatched executable or digest.
    /// Native spawning rejects bundles on platforms without this implementation.
    pub fn with_tool_bundle(mut self, bundle: AdapterToolBundle) -> Result<Self, ProcessError> {
        let executable = bundle.executable();
        if self.program != executable.source()
            || self.expected_executable_digest != Some(executable.digest())
        {
            return Err(ProcessError::InvalidInput(
                "tool bundle executable does not match the authorized command".to_owned(),
            ));
        }
        self.tool_bundle = Some(bundle);
        Ok(self)
    }

    /// Opts a reviewed Node bundle into a host-owned heap policy.
    ///
    /// Native spawning derives the flag from its actual hard memory limit and
    /// inserts it before the sandbox-owned driver. Caller arguments stay after
    /// that driver and cannot override Node's execution flags.
    ///
    /// # Errors
    /// Returns [`ProcessError::InvalidInput`] unless an authenticated tool bundle
    /// is already attached. Generic adapter commands keep their original mode.
    pub fn with_node_heap_policy(
        mut self,
        policy: AdapterNodeHeapPolicy,
    ) -> Result<Self, ProcessError> {
        if self.tool_bundle.is_none() {
            return Err(ProcessError::InvalidInput(
                "Node heap policy requires an authenticated tool bundle".to_owned(),
            ));
        }
        self.node_heap_policy = Some(policy);
        Ok(self)
    }

    /// Appends one non-path literal argument.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidInput`] when the argument contains path
    /// separators, Windows drive syntax, a root, or a parent-directory
    /// component. Source and repository paths must cross only inside the
    /// bounded protocol payload.
    pub fn arg(mut self, argument: impl AsRef<OsStr>) -> Result<Self, ProcessError> {
        let argument = argument.as_ref();
        let candidate = std::path::Path::new(argument);
        if contains_path_syntax(argument)
            || candidate.has_root()
            || candidate.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::Prefix(_) | std::path::Component::ParentDir
                )
            })
        {
            return Err(ProcessError::InvalidInput(
                "adapter arguments cannot contain path syntax".to_owned(),
            ));
        }
        self.arguments.push(argument.to_owned());
        Ok(self)
    }
}

pub(crate) fn copy_authenticated_executable(
    input: &mut impl Read,
    declared_bytes: u64,
    expected_digest: Option<AdapterExecutableDigest>,
    output: &mut impl Write,
    cancellation: &rootlight_cancel::Cancellation,
) -> Result<AdapterExecutableDigest, ProcessError> {
    cancellation.check()?;
    if declared_bytes == 0 || declared_bytes > MAX_ADAPTER_EXECUTABLE_BYTES {
        return Err(ProcessError::InvalidInput(
            "the adapter executable size is outside the hard limit".to_owned(),
        ));
    }

    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0_u8; EXECUTABLE_COPY_BUFFER_BYTES];
    let mut observed_bytes = 0_u64;
    loop {
        cancellation.check()?;
        let read = input
            .read(&mut buffer)
            .map_err(|error| ProcessError::io("read opened adapter executable", error))?;
        cancellation.check()?;
        if read == 0 {
            break;
        }
        observed_bytes = observed_bytes
            .checked_add(u64::try_from(read).map_err(|_| {
                ProcessError::InvalidInput(
                    "the adapter executable size is not representable".to_owned(),
                )
            })?)
            .ok_or_else(|| {
                ProcessError::InvalidInput(
                    "the adapter executable size is not representable".to_owned(),
                )
            })?;
        if observed_bytes > MAX_ADAPTER_EXECUTABLE_BYTES || observed_bytes > declared_bytes {
            return Err(ProcessError::InvalidInput(
                "the opened adapter executable changed during staging".to_owned(),
            ));
        }
        hasher.update(&buffer[..read]);
        output
            .write_all(&buffer[..read])
            .map_err(|error| ProcessError::io("write staged adapter executable", error))?;
    }
    if observed_bytes != declared_bytes {
        return Err(ProcessError::InvalidInput(
            "the opened adapter executable changed during staging".to_owned(),
        ));
    }

    let digest = AdapterExecutableDigest::from_bytes(*hasher.finalize().as_bytes());
    if expected_digest.is_some_and(|expected| expected != digest) {
        return Err(ProcessError::InvalidInput(
            "the opened adapter executable identity does not match negotiation".to_owned(),
        ));
    }
    Ok(digest)
}

fn contains_path_syntax(argument: &OsStr) -> bool {
    let rendered = argument.to_string_lossy();
    let bytes = rendered.as_bytes();
    rendered.contains(['/', '\\'])
        || bytes.windows(2).enumerate().any(|(index, pair)| {
            pair[0].is_ascii_alphabetic()
                && pair[1] == b':'
                && (index == 0
                    || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_'))
        })
}

/// Live adapter process held inside its exact native isolation scope.
#[derive(Debug)]
pub struct IsolatedAdapterProcess {
    inner: platform::IsolatedAdapterProcess,
    report: AdapterIsolationReport,
}

impl IsolatedAdapterProcess {
    /// Returns the verified isolation evidence for this exact process.
    #[must_use]
    pub const fn report(&self) -> &AdapterIsolationReport {
        &self.report
    }

    /// Returns the exact operating-system process identifier.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    /// Takes the quota-limited input writer.
    pub fn take_stdin(&mut self) -> Option<AdapterStdin> {
        let limit = self.inner.input_limit();
        self.inner
            .take_stdin()
            .map(|inner| AdapterStdin::new(inner, limit))
    }

    /// Takes the quota-limited output reader.
    pub fn take_stdout(&mut self) -> Option<AdapterStdout> {
        let limit = self.inner.output_limit();
        self.inner
            .take_stdout()
            .map(|inner| AdapterStdout::new(inner, limit))
    }

    /// Takes the quota-limited diagnostic reader.
    pub fn take_stderr(&mut self) -> Option<AdapterStderr> {
        let limit = self.inner.diagnostic_limit();
        self.inner
            .take_stderr()
            .map(|inner| AdapterStderr::new(inner, limit))
    }

    /// Returns the exit status when the exact adapter has terminated.
    ///
    /// # Errors
    ///
    /// Returns an error when the exact process handle cannot be queried.
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, ProcessError> {
        self.inner.try_wait()
    }

    /// Terminates the complete native adapter process scope.
    ///
    /// # Errors
    ///
    /// Returns an error when native Job termination fails.
    pub fn terminate(&self) -> Result<(), ProcessError> {
        self.inner.terminate()
    }

    /// Waits until every process in the native adapter scope has exited.
    ///
    /// # Errors
    ///
    /// Returns an error when accounting fails or the deadline expires.
    pub fn wait_empty(&self, deadline: Instant) -> Result<(), ProcessError> {
        self.inner.wait_empty(deadline)
    }

    #[cfg(all(test, windows))]
    pub(crate) fn workspace_root(&self) -> &std::path::Path {
        self.inner.workspace_root()
    }
}

/// Quota-limited adapter input pipe.
#[derive(Debug)]
pub struct AdapterStdin {
    inner: platform::ChildStdin,
    remaining: usize,
}

impl AdapterStdin {
    fn new(inner: platform::ChildStdin, remaining: usize) -> Self {
        Self { inner, remaining }
    }
}

impl Write for AdapterStdin {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "adapter input exceeds its hard byte limit",
            ));
        }
        let written = self.inner.write(buffer)?;
        self.remaining = self.remaining.saturating_sub(written);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

macro_rules! bounded_reader {
    ($name:ident, $inner:ty) => {
        #[doc = concat!("Quota-limited adapter ", stringify!($name), " pipe.")]
        #[derive(Debug)]
        pub struct $name {
            inner: $inner,
            remaining: usize,
            limit_reached: bool,
        }

        impl $name {
            fn new(inner: $inner, remaining: usize) -> Self {
                Self {
                    inner,
                    remaining,
                    limit_reached: false,
                }
            }
        }

        impl Read for $name {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if buffer.is_empty() {
                    return Ok(0);
                }
                if self.limit_reached {
                    return Err(io::Error::other(
                        "adapter output exceeds its hard byte limit",
                    ));
                }
                if self.remaining == 0 {
                    let mut probe = [0_u8; 1];
                    if self.inner.read(&mut probe)? == 0 {
                        return Ok(0);
                    }
                    self.limit_reached = true;
                    return Err(io::Error::other(
                        "adapter output exceeds its hard byte limit",
                    ));
                }
                let requested = buffer.len().min(self.remaining);
                let read = self.inner.read(&mut buffer[..requested])?;
                self.remaining = self.remaining.saturating_sub(read);
                Ok(read)
            }
        }
    };
}

bounded_reader!(AdapterStdout, platform::ChildStdout);
bounded_reader!(AdapterStderr, platform::ChildStderr);

/// Starts an adapter inside the verified native isolation scope.
///
/// The executable is copied into an operation-owned immutable runtime
/// directory. The child receives no repository path or user environment, and
/// Rootlight grants it no writable filesystem location. Source and results
/// cross only bounded pipes. The command must carry an executable digest from
/// a host-authorized negotiation or fixed first-party companion boundary.
///
/// On Unix, the child readiness record only coordinates stream framing. It is
/// cooperative launcher output, not kernel-backed executable authentication;
/// safety depends on matching the staged bytes to the separately authorized
/// digest before any process is created.
///
/// # Errors
///
/// Returns [`ProcessError`] when the authenticated executable digest is
/// missing, or when policy preparation, staging, native process creation,
/// verification, or containment fails. A missing digest is rejected before
/// staging or process creation.
pub fn spawn_isolated_adapter(
    command: AdapterProcessCommand,
    limits: AdapterSandboxLimits,
) -> Result<IsolatedAdapterProcess, ProcessError> {
    spawn_isolated_adapter_with_cancellation(
        command,
        limits,
        &rootlight_cancel::Cancellation::new(),
    )
}

/// Stages and starts an isolated adapter while observing caller cancellation.
///
/// Cancellation is checked between executable-copy chunks and native setup
/// stages, and while waiting for launcher verification. Native filesystem calls
/// remain synchronous; a call already in progress must return before its next
/// cancellation checkpoint. Failed preparation removes its owned workspace and
/// terminates and reaps any child that has already started.
///
/// # Errors
///
/// Returns [`ProcessError::Cancelled`] when cancellation wins, or the same
/// authentication, containment, and process errors as [`spawn_isolated_adapter`].
pub fn spawn_isolated_adapter_with_cancellation(
    command: AdapterProcessCommand,
    limits: AdapterSandboxLimits,
    cancellation: &rootlight_cancel::Cancellation,
) -> Result<IsolatedAdapterProcess, ProcessError> {
    if command.expected_executable_digest.is_none() {
        return Err(ProcessError::InvalidInput(
            "native adapter isolation requires a host-authorized executable digest".to_owned(),
        ));
    }
    cancellation.check()?;
    if command.node_heap_policy.is_some() && command.tool_bundle.is_none() {
        return Err(ProcessError::InvalidInput(
            "Node heap policy requires an authenticated tool bundle".to_owned(),
        ));
    }
    if let Some(bundle) = &command.tool_bundle
        && (command.program != bundle.executable().source()
            || command.expected_executable_digest != Some(bundle.executable().digest()))
    {
        return Err(ProcessError::InvalidInput(
            "tool bundle executable does not match the authorized command".to_owned(),
        ));
    }
    #[cfg(not(windows))]
    if command.tool_bundle.is_some() {
        return Err(ProcessError::UnsupportedPlatform);
    }
    let (inner, report) = platform::spawn_isolated_adapter(command, limits, cancellation)?;
    if let Err(cancelled) = cancellation.check() {
        inner.fail_closed_cleanup()?;
        return Err(cancelled.into());
    }
    if !report.permits_deep_adapter() {
        inner.fail_closed_cleanup()?;
        return Err(ProcessError::InvalidInput(
            "native adapter isolation remains incomplete".to_owned(),
        ));
    }
    Ok(IsolatedAdapterProcess { inner, report })
}

/// Applies the Unix native profile and enters the adapter dispatch contract.
///
/// This entry point is reserved for the operation-owned executable staged by
/// [`spawn_isolated_adapter`]. It writes a cooperative readiness record only
/// after all native controls are active. The record is not an authentication
/// proof; the parent authenticates staged bytes before creating this process.
///
/// # Errors
///
/// Returns [`ProcessError`] when launcher arguments are invalid or a required
/// native control cannot be established. Linux replaces the process and never
/// returns; macOS returns the verified final-stage adapter arguments so the
/// already hard-limited process can dispatch without another `exec`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn enter_isolated_adapter_launcher(
    arguments: impl Iterator<Item = OsString>,
) -> Result<IsolatedAdapterEntry, ProcessError> {
    platform::enter_isolated_adapter_launcher(arguments)
}

/// Hard limits applied to a native isolated adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterSandboxLimits {
    memory_bytes: usize,
    cpu_ticks: i64,
    cpu_seconds: u64,
}

impl AdapterSandboxLimits {
    /// Validates hard aggregate memory and CPU-time ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidInput`] when either limit is zero or the
    /// CPU duration cannot be represented by a native hard-limit unit.
    pub fn new(memory_bytes: usize, cpu_time: Duration) -> Result<Self, ProcessError> {
        if memory_bytes == 0 {
            return Err(ProcessError::InvalidInput(
                "adapter memory limit must be nonzero".to_owned(),
            ));
        }
        if cpu_time.is_zero() {
            return Err(ProcessError::InvalidInput(
                "adapter CPU-time limit must be nonzero".to_owned(),
            ));
        }
        let ticks = cpu_time.as_nanos().div_ceil(100);
        let cpu_ticks = i64::try_from(ticks).map_err(|_| {
            ProcessError::InvalidInput(
                "adapter CPU-time limit exceeds the Windows representation".to_owned(),
            )
        })?;
        let cpu_seconds = cpu_time
            .as_secs()
            .checked_add(u64::from(cpu_time.subsec_nanos() != 0))
            .ok_or_else(|| {
                ProcessError::InvalidInput(
                    "adapter CPU-time limit exceeds the Unix representation".to_owned(),
                )
            })?;
        Ok(Self {
            memory_bytes,
            cpu_ticks,
            cpu_seconds,
        })
    }

    /// Returns the aggregate memory ceiling in bytes.
    #[must_use]
    pub const fn memory_limit_bytes(self) -> usize {
        self.memory_bytes
    }

    /// Returns the Windows aggregate CPU ceiling in 100-nanosecond ticks.
    ///
    /// Construction rounds a nonzero duration upward to this native unit.
    #[must_use]
    pub const fn cpu_limit_100ns_ticks(self) -> i64 {
        self.cpu_ticks
    }

    /// Returns the Unix aggregate CPU ceiling rounded upward to whole seconds.
    #[must_use]
    pub const fn cpu_limit_seconds(self) -> u64 {
        self.cpu_seconds
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) const fn memory_bytes(self) -> usize {
        self.memory_bytes
    }

    #[cfg(windows)]
    pub(crate) const fn cpu_ticks(self) -> i64 {
        self.cpu_ticks
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) const fn cpu_seconds(self) -> u64 {
        self.cpu_seconds
    }
}

/// Probes Windows deep-adapter isolation without executing adapter code.
///
/// The process is created suspended with the explicit standard-handle list,
/// zero-capability AppContainer token, image-load mitigations, and hard Job
/// Object limits. It is then terminated and reaped before its primary thread
/// is resumed. The report distinguishes independently enforced mechanisms
/// from unavailable parts of composite controls.
///
/// # Errors
///
/// Returns [`ProcessError`] when command validation, native policy setup,
/// suspended process creation, Job assignment, termination, or reaping fails.
pub fn probe_windows_adapter_isolation(
    command: ProcessCommand,
    limits: AdapterSandboxLimits,
) -> Result<AdapterIsolationReport, ProcessError> {
    platform::probe_windows_adapter_isolation(command, limits)
}

const fn required_controls() -> [AdapterControl; 9] {
    [
        AdapterControl::FilesystemView,
        AdapterControl::TemporaryDirectory,
        AdapterControl::NetworkEgress,
        AdapterControl::ProcessCreation,
        AdapterControl::Memory,
        AdapterControl::Cpu,
        AdapterControl::Handles,
        AdapterControl::DynamicLibrarySearch,
        AdapterControl::DescendantCleanup,
    ]
}

fn required_mechanisms(
    platform: AdapterIsolationPlatform,
    control: AdapterControl,
) -> &'static [AdapterIsolationMechanism] {
    match platform {
        AdapterIsolationPlatform::Linux => linux_required_mechanisms(control),
        AdapterIsolationPlatform::MacOs => macos_required_mechanisms(control),
        AdapterIsolationPlatform::Windows => windows_required_mechanisms(control),
    }
}

fn windows_required_mechanisms(control: AdapterControl) -> &'static [AdapterIsolationMechanism] {
    use AdapterIsolationMechanism::{
        AppContainerProfileStorageRemoved, AppContainerWithoutNetworkCapabilities,
        ControlledReadOnlyCurrentDirectory, HardTemporaryByteLimit, ImageLoadMitigations,
        InheritedHandleAllowlist, JobActiveProcessLimit, JobCpuTimeLimit, JobMemoryLimit,
        KillOnCloseJob, RepositoryPathsWithheld, SourceViaBoundedStdin,
        StagedExecutableAppContainerAcl, TemporaryStorageDenied, UserProfileDenied,
    };

    match control {
        AdapterControl::FilesystemView => &[
            SourceViaBoundedStdin,
            RepositoryPathsWithheld,
            UserProfileDenied,
            StagedExecutableAppContainerAcl,
        ],
        AdapterControl::TemporaryDirectory => &[
            TemporaryStorageDenied,
            AppContainerProfileStorageRemoved,
            HardTemporaryByteLimit,
        ],
        AdapterControl::NetworkEgress => &[AppContainerWithoutNetworkCapabilities],
        AdapterControl::ProcessCreation => &[JobActiveProcessLimit],
        AdapterControl::Memory => &[JobMemoryLimit],
        AdapterControl::Cpu => &[JobCpuTimeLimit],
        AdapterControl::Handles => &[InheritedHandleAllowlist],
        AdapterControl::DynamicLibrarySearch => {
            &[ImageLoadMitigations, ControlledReadOnlyCurrentDirectory]
        }
        AdapterControl::DescendantCleanup => &[KillOnCloseJob],
    }
}

fn linux_required_mechanisms(control: AdapterControl) -> &'static [AdapterIsolationMechanism] {
    use AdapterIsolationMechanism::{
        AddressSpaceRlimit, CpuTimeRlimit, FileDescriptorRlimit, LandlockReadOnlyView,
        NativeFilesystemWritesDenied, OperationOwnedImmutableExecutable, ProcessGroupCleanup,
        RepositoryPathsWithheld, SeccompNetworkDenied, SeccompProcessCreationDenied,
        SecureLoaderEnvironment, SourceViaBoundedStdin, StandardIoDescriptorAllowlist,
    };

    match control {
        AdapterControl::FilesystemView => &[
            SourceViaBoundedStdin,
            RepositoryPathsWithheld,
            OperationOwnedImmutableExecutable,
            LandlockReadOnlyView,
        ],
        AdapterControl::TemporaryDirectory => &[NativeFilesystemWritesDenied],
        AdapterControl::NetworkEgress => &[SeccompNetworkDenied],
        AdapterControl::ProcessCreation => &[SeccompProcessCreationDenied],
        AdapterControl::Memory => &[AddressSpaceRlimit],
        AdapterControl::Cpu => &[CpuTimeRlimit],
        AdapterControl::Handles => &[StandardIoDescriptorAllowlist, FileDescriptorRlimit],
        AdapterControl::DynamicLibrarySearch => &[SecureLoaderEnvironment, LandlockReadOnlyView],
        AdapterControl::DescendantCleanup => &[ProcessGroupCleanup],
    }
}

fn macos_required_mechanisms(control: AdapterControl) -> &'static [AdapterIsolationMechanism] {
    use AdapterIsolationMechanism::{
        CpuTimeRlimit, FileDescriptorRlimit, JetsamPhysicalFootprintLimit,
        NativeFilesystemWritesDenied, OperationOwnedImmutableExecutable, ProcessGroupCleanup,
        RepositoryPathsWithheld, SeatbeltNetworkDenied, SeatbeltProcessCreationDenied,
        SeatbeltReadOnlyView, SecureLoaderEnvironment, SourceViaBoundedStdin,
        StandardIoDescriptorAllowlist,
    };

    match control {
        AdapterControl::FilesystemView => &[
            SourceViaBoundedStdin,
            RepositoryPathsWithheld,
            OperationOwnedImmutableExecutable,
            SeatbeltReadOnlyView,
        ],
        AdapterControl::TemporaryDirectory => &[NativeFilesystemWritesDenied],
        AdapterControl::NetworkEgress => &[SeatbeltNetworkDenied],
        AdapterControl::ProcessCreation => &[SeatbeltProcessCreationDenied],
        AdapterControl::Memory => &[JetsamPhysicalFootprintLimit],
        AdapterControl::Cpu => &[CpuTimeRlimit],
        AdapterControl::Handles => &[StandardIoDescriptorAllowlist, FileDescriptorRlimit],
        AdapterControl::DynamicLibrarySearch => &[SecureLoaderEnvironment, SeatbeltReadOnlyView],
        AdapterControl::DescendantCleanup => &[ProcessGroupCleanup],
    }
}

const fn unavailable_reason(control: AdapterControl) -> &'static str {
    match control {
        AdapterControl::FilesystemView => "approved_immutable_input_view_unavailable",
        AdapterControl::TemporaryDirectory => "private_bounded_temporary_directory_unavailable",
        AdapterControl::NetworkEgress => "network_egress_denial_unavailable",
        AdapterControl::ProcessCreation => "process_creation_limit_unavailable",
        AdapterControl::Memory => "hard_memory_limit_unavailable",
        AdapterControl::Cpu => "hard_cpu_limit_unavailable",
        AdapterControl::Handles => "inherited_handle_allowlist_unavailable",
        AdapterControl::DynamicLibrarySearch => "secure_dynamic_library_search_unavailable",
        AdapterControl::DescendantCleanup => "descendant_cleanup_unavailable",
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn zero_limits_are_rejected() {
        assert!(AdapterSandboxLimits::new(0, Duration::from_secs(1)).is_err());
        assert!(AdapterSandboxLimits::new(1, Duration::ZERO).is_err());
    }

    #[test]
    fn native_spawn_rejects_a_missing_executable_digest_before_platform_work() {
        let command = AdapterProcessCommand::new("missing-adapter", 1, 1, 1)
            .expect("nonzero stream quotas validate");
        let limits = AdapterSandboxLimits::new(1, Duration::from_secs(1))
            .expect("nonzero sandbox limits validate");

        assert!(matches!(
            spawn_isolated_adapter(command, limits),
            Err(ProcessError::InvalidInput(message))
                if message
                    == "native adapter isolation requires a host-authorized executable digest"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unauthenticated_spoof_executable_never_starts() {
        use std::{fs, os::unix::fs::PermissionsExt as _};

        let directory = tempfile::tempdir().expect("fixture directory creates");
        let executable = directory.path().join("spoof-adapter");
        let sentinel = directory.path().join("started");
        let script = format!(
            "#!/bin/sh\nprintf started > '{}'\nprintf 'rootlight-native-isolated/1\\n'\nread _\n",
            sentinel.display()
        );
        fs::write(&executable, script).expect("spoof executable writes");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
            .expect("spoof executable becomes executable");
        let command = AdapterProcessCommand::new(executable, 1, 64, 64)
            .expect("nonzero stream quotas validate");
        let limits = AdapterSandboxLimits::new(64 * 1024 * 1024, Duration::from_secs(1))
            .expect("nonzero sandbox limits validate");

        match spawn_isolated_adapter(command, limits) {
            Err(ProcessError::InvalidInput(message)) => assert_eq!(
                message,
                "native adapter isolation requires a host-authorized executable digest"
            ),
            Ok(process) => {
                let _ = process.terminate();
                let _ = process.wait_empty(Instant::now() + Duration::from_secs(2));
                panic!("unauthenticated spoof executable was started");
            }
            Err(error) => panic!("missing digest returned the wrong error: {error}"),
        }
        assert!(
            !sentinel.exists(),
            "unauthenticated spoof executable reached its entry point"
        );
    }

    #[test]
    fn executable_copy_stops_before_writing_a_cancelled_chunk() {
        use rootlight_cancel::{Cancellation, CancellationReason};

        struct CancellingReader<'a> {
            cancellation: &'a Cancellation,
            reads: usize,
        }

        impl Read for CancellingReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                buffer[0] = b'x';
                if self.reads == 2 {
                    self.cancellation.cancel(CancellationReason::Shutdown);
                }
                Ok(1)
            }
        }

        let cancellation = Cancellation::new();
        let mut reader = CancellingReader {
            cancellation: &cancellation,
            reads: 0,
        };
        let mut output = Vec::new();
        let result =
            copy_authenticated_executable(&mut reader, 3, None, &mut output, &cancellation);
        assert!(matches!(result, Err(ProcessError::Cancelled(cancelled))
            if cancelled.reason() == CancellationReason::Shutdown));
        assert_eq!(reader.reads, 2);
        assert_eq!(
            output, b"x",
            "the cancelled chunk must not reach staged storage"
        );
    }

    #[test]
    fn cancelled_spawn_does_not_open_the_executable() {
        use rootlight_cancel::{Cancellation, CancellationReason};

        let cancellation = Cancellation::new();
        cancellation.cancel(CancellationReason::Shutdown);
        let command = AdapterProcessCommand::new("missing-adapter", 1, 1, 1)
            .expect("stream limits validate")
            .expected_executable_digest(AdapterExecutableDigest::from_bytes([1; 32]));
        let limits =
            AdapterSandboxLimits::new(1, Duration::from_secs(1)).expect("sandbox limits validate");
        assert!(
            matches!(spawn_isolated_adapter_with_cancellation(command, limits, &cancellation),
            Err(ProcessError::Cancelled(cancelled)) if cancelled.reason() == CancellationReason::Shutdown)
        );
    }

    #[test]
    fn executable_copy_is_bound_to_declared_size_and_digest() {
        let executable = b"reviewed adapter executable";
        let expected = AdapterExecutableDigest::from_bytes(*blake3::hash(executable).as_bytes());
        let mut output = Vec::new();
        let observed = copy_authenticated_executable(
            &mut Cursor::new(executable),
            u64::try_from(executable.len()).expect("fixture length fits u64"),
            Some(expected),
            &mut output,
            &rootlight_cancel::Cancellation::new(),
        )
        .expect("matching executable stages");
        assert_eq!(observed, expected);
        assert_eq!(output, executable);

        let mismatch = AdapterExecutableDigest::from_bytes([0xa5; blake3::OUT_LEN]);
        assert!(matches!(
            copy_authenticated_executable(
                &mut Cursor::new(executable),
                u64::try_from(executable.len()).expect("fixture length fits u64"),
                Some(mismatch),
                &mut Vec::new(),
                &rootlight_cancel::Cancellation::new(),
            ),
            Err(ProcessError::InvalidInput(_))
        ));
        assert!(matches!(
            copy_authenticated_executable(
                &mut Cursor::new(executable),
                u64::try_from(executable.len() - 1).expect("fixture length fits u64"),
                Some(expected),
                &mut Vec::new(),
                &rootlight_cancel::Cancellation::new(),
            ),
            Err(ProcessError::InvalidInput(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn adapter_arguments_reject_windows_path_escape_forms() {
        let command = || {
            AdapterProcessCommand::new("adapter.exe", 1, 1, 1)
                .expect("nonzero stream quotas validate")
        };

        assert!(command().arg("--protocol-v1").is_ok());
        assert!(command().arg("platform::os::tests::adapter_helper").is_ok());
        assert!(command().arg(r"C:\repository\source.rs").is_err());
        assert!(command().arg(r"C:repository\source.rs").is_err());
        assert!(command().arg(r"\repository\source.rs").is_err());
        assert!(command().arg(r"..\source.rs").is_err());
        assert!(command().arg(r"--source=C:\repository\source.rs").is_err());
        assert!(command().arg("--source=C:source.rs").is_err());
    }

    #[test]
    fn suspended_probe_does_not_overclaim_runtime_controls() {
        let report = AdapterIsolationReport::windows_suspended_probe();
        assert!(report.control(AdapterControl::NetworkEgress).is_enforced());
        assert!(report.control(AdapterControl::Memory).is_enforced());
        assert!(report.control(AdapterControl::Handles).is_enforced());
        assert!(
            !report
                .control(AdapterControl::TemporaryDirectory)
                .is_enforced()
        );
        assert!(
            !report
                .control(AdapterControl::DynamicLibrarySearch)
                .is_enforced()
        );
        assert!(!report.permits_deep_adapter());
    }

    #[test]
    fn isolated_process_uses_the_explicitly_narrowed_windows_contract() {
        let report = AdapterIsolationReport::windows_isolated_process();
        assert!(report.permits_deep_adapter());
        let runtime_handles = report
            .mechanisms()
            .iter()
            .find(|evidence| {
                evidence.mechanism() == AdapterIsolationMechanism::RuntimeHandleCountLimit
            })
            .expect("runtime-handle evidence exists");
        assert!(!runtime_handles.is_enforced());
        let cwd_exclusion = report
            .mechanisms()
            .iter()
            .find(|evidence| {
                evidence.mechanism() == AdapterIsolationMechanism::CurrentDirectoryDllExclusion
            })
            .expect("current-directory evidence exists");
        assert!(!cwd_exclusion.is_enforced());
    }
    // Old space must be derived from whole native-limit MiB without overflow or a zero flag.
    #[test]
    fn node_heap_policy_uses_the_actual_job_limit_and_omits_zero_caps() {
        let policy = AdapterNodeHeapPolicy::ThreeQuarterOldSpace;
        let mib = 1024 * 1024;
        for (bytes, expected) in [
            (1, None),
            (mib - 1, None),
            (mib, None),
            (2 * mib - 1, None),
            (2 * mib, Some(1)),
            (3 * mib, Some(2)),
            (4 * mib, Some(3)),
            (5 * mib, Some(3)),
            (1024 * mib, Some(768)),
            (1024 * mib + mib - 1, Some(768)),
        ] {
            let limits = AdapterSandboxLimits::new(bytes, Duration::from_secs(1)).unwrap();
            assert_eq!(policy.old_space_limit_mib(limits), expected, "{bytes}");
        }
        let limits = AdapterSandboxLimits::new(usize::MAX, Duration::from_secs(1)).unwrap();
        let whole = usize::MAX / mib;
        assert_eq!(
            policy.old_space_limit_mib(limits),
            Some(whole.checked_mul(3).unwrap() / 4)
        );
        assert_eq!(policy.identity_domain(), b"rootlight.adapter-node-heap/1\0");
    }

    #[test]
    fn node_heap_policy_is_explicit_bundle_only_and_does_not_change_bundle_identity() {
        let generic = AdapterProcessCommand::new("adapter.exe", 1, 1, 1).unwrap();
        assert_eq!(generic.node_heap_policy, None);
        assert!(matches!(
            generic.with_node_heap_policy(AdapterNodeHeapPolicy::ThreeQuarterOldSpace),
            Err(ProcessError::InvalidInput(_))
        ));
        let rows = [
            (AdapterToolMemberRole::NodeExecutable, "node.exe", 1_u8),
            (AdapterToolMemberRole::Driver, "driver.js", 2_u8),
            (
                AdapterToolMemberRole::Compiler,
                "compiler/typescript.js",
                3_u8,
            ),
        ]
        .into_iter()
        .map(|(role, name, byte)| {
            AdapterToolMember::new(
                role,
                name.to_owned(),
                std::env::temp_dir().join(name),
                1,
                AdapterExecutableDigest::from_bytes([byte; 32]),
            )
            .unwrap()
        })
        .collect();
        let bundle = AdapterToolBundle::new(rows, &rootlight_cancel::Cancellation::new()).unwrap();
        let fingerprint = bundle.fingerprint();
        let command = AdapterProcessCommand::new(bundle.executable().source(), 1, 1, 1)
            .unwrap()
            .expected_executable_digest(bundle.executable().digest())
            .with_tool_bundle(bundle)
            .unwrap();
        assert_eq!(command.node_heap_policy, None);
        let command = command
            .with_node_heap_policy(AdapterNodeHeapPolicy::ThreeQuarterOldSpace)
            .unwrap()
            .arg("--max-old-space-size=4096")
            .unwrap();
        assert_eq!(
            command.node_heap_policy,
            Some(AdapterNodeHeapPolicy::ThreeQuarterOldSpace)
        );
        assert_eq!(
            command.tool_bundle.as_ref().unwrap().fingerprint(),
            fingerprint
        );
        assert_eq!(
            command.arguments,
            [OsString::from("--max-old-space-size=4096")]
        );
    }
}
