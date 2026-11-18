//! Explicit process-ownership primitives for Rootlight security boundaries.
//!
//! The native adapter facade stages immutable executables and reviewed tool
//! inputs, inherits explicit streams, and retains exact process-scope authority.

#![deny(unsafe_code)]

mod adapter;
mod error;
mod platform;
mod process;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use adapter::enter_isolated_adapter_launcher;
pub use adapter::{
    AdapterControl, AdapterControlEvidence, AdapterExecutableDigest, AdapterIsolationMechanism,
    AdapterIsolationPlatform, AdapterIsolationReport, AdapterMechanismEvidence,
    AdapterNodeHeapPolicy, AdapterProcessCommand, AdapterSandboxLimits, AdapterStderr,
    AdapterStdin, AdapterStdout, AdapterToolBundle, AdapterToolMember, AdapterToolMemberRole,
    AuthenticatedAdapterExecutable, IsolatedAdapterEntry, IsolatedAdapterProcess,
    MAX_ADAPTER_EXECUTABLE_BYTES, MAX_ADAPTER_TOOL_BUNDLE_BYTES, MAX_ADAPTER_TOOL_MEMBERS,
    probe_windows_adapter_isolation, spawn_isolated_adapter,
    spawn_isolated_adapter_with_cancellation,
};
pub use error::ProcessError;
pub use process::{
    ChildProcess, ChildStderr, ChildStdin, ChildStdout, KillOnCloseJob, ProcessCommand, StdioMode,
};
