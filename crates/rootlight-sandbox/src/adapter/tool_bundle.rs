//! Host-authorized interpreter inputs for the Windows adapter sandbox.
//!
//! The fingerprint binds reviewed tool bytes and staged roles, independently of
//! install paths. Integrity validation never authorizes caller-selected code.

use std::path::{Component, Path, PathBuf};

use rootlight_cancel::Cancellation;

use super::{AdapterExecutableDigest, MAX_ADAPTER_EXECUTABLE_BYTES};
use crate::ProcessError;

/// Maximum number of files in one isolated tool bundle.
pub const MAX_ADAPTER_TOOL_MEMBERS: usize = 1_024;
/// Maximum combined declared bytes in one isolated tool bundle.
pub const MAX_ADAPTER_TOOL_BUNDLE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_MEMBER_NAME_BYTES: usize = 240;
// Native staging already rejects aliases and reparses. Node must not repeat
// ancestor realpath probes outside the AppContainer's admitted filesystem view.
pub(crate) const NODE_LOADER_ARGUMENTS: [&str; 2] =
    ["--preserve-symlinks-main", "--preserve-symlinks"];

/// Fixed purpose of one reviewed interpreter-bundle member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterToolMemberRole {
    /// The exact Node executable started as the sandbox's only process.
    NodeExecutable,
    /// Root-owned JavaScript entry point passed internally to Node.
    Driver,
    /// Pinned compiler JavaScript loaded by the fixed driver.
    Compiler,
    /// Inert compiler declaration files.
    Declaration,
}

impl AdapterToolMemberRole {
    const fn tag(self) -> u8 {
        match self {
            Self::NodeExecutable => 1,
            Self::Driver => 2,
            Self::Compiler => 3,
            Self::Declaration => 4,
        }
    }
}

/// One source file and its immutable, normalized bundle placement.
///
/// Source paths must come from the host's installed tool policy, never analyzed
/// repositories or requests. A matching digest proves integrity, not permission.
#[derive(Debug, Clone)]
pub struct AdapterToolMember {
    role: AdapterToolMemberRole,
    name: String,
    source: PathBuf,
    declared_bytes: u64,
    digest: AdapterExecutableDigest,
}

impl AdapterToolMember {
    /// Validates a file's declared role, relative placement and integrity inputs.
    ///
    /// `name` uses ASCII slash-separated components without Windows aliases.
    /// No source file is opened until native staging, which rejects reparses and
    /// aliases and verifies the securely opened bytes before process creation.
    ///
    /// # Errors
    /// Returns [`ProcessError::InvalidInput`] for invalid paths or file sizes.
    pub fn new(
        role: AdapterToolMemberRole,
        name: String,
        source: PathBuf,
        declared_bytes: u64,
        digest: AdapterExecutableDigest,
    ) -> Result<Self, ProcessError> {
        validate_member_name(&name)?;
        if !source.is_absolute()
            || source.as_os_str().as_encoded_bytes().len() > 32_767
            || source.components().count() > 128
            || source
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || declared_bytes == 0
            || declared_bytes > MAX_ADAPTER_EXECUTABLE_BYTES
        {
            return Err(invalid("tool member source or size is invalid"));
        }
        #[cfg(windows)]
        if !matches!(source.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        {
            return Err(invalid("tool member sources must use a local drive"));
        }
        Ok(Self {
            role,
            name,
            source,
            declared_bytes,
            digest,
        })
    }

    /// Returns the fixed member purpose.
    #[must_use]
    pub const fn role(&self) -> AdapterToolMemberRole {
        self.role
    }

    /// Returns the normalized slash-separated staged name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the host-selected absolute source path.
    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Returns the exact byte count required during staging.
    #[must_use]
    pub const fn declared_bytes(&self) -> u64 {
        self.declared_bytes
    }

    /// Returns the exact BLAKE3 integrity required during staging.
    #[must_use]
    pub const fn digest(&self) -> AdapterExecutableDigest {
        self.digest
    }
}

/// Reviewed, bounded Node/driver/compiler inputs for one isolated process.
///
/// Exactly one executable, driver and compiler is required. Declarations are
/// optional. The host authorizes every source; this type validates integrity
/// metadata without granting trust to arbitrary executable or script paths.
#[derive(Debug, Clone)]
pub struct AdapterToolBundle {
    members: Vec<AdapterToolMember>,
    fingerprint: [u8; blake3::OUT_LEN],
    total_bytes: u64,
}

impl AdapterToolBundle {
    /// Validates all placements and derives an install-path-independent identity.
    ///
    /// # Errors
    /// Returns cancellation, or [`ProcessError::InvalidInput`] for missing roles,
    /// Windows path aliases, file/directory collisions, repeated source paths or
    /// exceeded count/byte ceilings. This operation does not open source files.
    pub fn new(
        mut members: Vec<AdapterToolMember>,
        cancellation: &Cancellation,
    ) -> Result<Self, ProcessError> {
        cancellation.check()?;
        if members.is_empty() || members.len() > MAX_ADAPTER_TOOL_MEMBERS {
            return Err(invalid(
                "tool bundle member count is outside the hard limit",
            ));
        }
        let mut counts = [0_usize; 3];
        let mut total_bytes = 0_u64;
        for (index, member) in members.iter().enumerate() {
            cancellation.check()?;
            total_bytes = total_bytes
                .checked_add(member.declared_bytes)
                .filter(|total| *total <= MAX_ADAPTER_TOOL_BUNDLE_BYTES)
                .ok_or_else(|| invalid("tool bundle bytes exceed the hard limit"))?;
            match member.role {
                AdapterToolMemberRole::NodeExecutable => counts[0] += 1,
                AdapterToolMemberRole::Driver => counts[1] += 1,
                AdapterToolMemberRole::Compiler => counts[2] += 1,
                AdapterToolMemberRole::Declaration => {}
            }
            for other in &members[..index] {
                cancellation.check()?;
                if member.name.eq_ignore_ascii_case(&other.name)
                    || is_file_ancestor(&member.name, &other.name)
                    || is_file_ancestor(&other.name, &member.name)
                    || has_directory_alias(&member.name, &other.name)
                    || member
                        .source
                        .as_os_str()
                        .as_encoded_bytes()
                        .eq_ignore_ascii_case(other.source.as_os_str().as_encoded_bytes())
                {
                    return Err(invalid("tool bundle contains a path or source alias"));
                }
            }
        }
        if counts != [1, 1, 1] {
            return Err(invalid(
                "tool bundle needs one Node executable, driver and compiler",
            ));
        }
        members.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"rootlight-adapter-tool-bundle/1\0");
        for argument in NODE_LOADER_ARGUMENTS {
            let argument_bytes = u64::try_from(argument.len())
                .map_err(|_| invalid("tool loader argument length is not representable"))?;
            hasher.update(&argument_bytes.to_le_bytes());
            hasher.update(argument.as_bytes());
        }
        hasher.update(&0_u64.to_le_bytes());
        for member in &members {
            cancellation.check()?;
            hasher.update(&[member.role.tag()]);
            let name_bytes = u64::try_from(member.name.len())
                .map_err(|_| invalid("tool member name length is not representable"))?;
            hasher.update(&name_bytes.to_le_bytes());
            hasher.update(member.name.as_bytes());
            hasher.update(&member.declared_bytes.to_le_bytes());
            hasher.update(&member.digest.as_bytes());
        }
        Ok(Self {
            members,
            fingerprint: *hasher.finalize().as_bytes(),
            total_bytes,
        })
    }

    /// Returns members in deterministic staged-name order.
    #[must_use]
    pub fn members(&self) -> &[AdapterToolMember] {
        &self.members
    }

    /// Returns the BLAKE3 bundle fingerprint, distinct from Node's executable hash.
    #[must_use]
    pub const fn fingerprint(&self) -> [u8; blake3::OUT_LEN] {
        self.fingerprint
    }

    /// Returns the total exact bytes that staging must authenticate.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(super) fn executable(&self) -> &AdapterToolMember {
        self.members
            .iter()
            .find(|member| member.role == AdapterToolMemberRole::NodeExecutable)
            .expect("bundle construction requires exactly one executable")
    }

    #[cfg(windows)]
    pub(crate) fn driver(&self) -> &AdapterToolMember {
        self.members
            .iter()
            .find(|member| member.role == AdapterToolMemberRole::Driver)
            .expect("bundle construction requires exactly one driver")
    }
}

fn is_file_ancestor(parent: &str, child: &str) -> bool {
    child
        .get(..parent.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(parent))
        && child.as_bytes().get(parent.len()) == Some(&b'/')
}

fn has_directory_alias(left: &str, right: &str) -> bool {
    for (left, right) in left.split('/').zip(right.split('/')) {
        if !left.eq_ignore_ascii_case(right) {
            break;
        }
        if left != right {
            return true;
        }
    }
    false
}

fn validate_member_name(name: &str) -> Result<(), ProcessError> {
    if name.is_empty() || name.len() > MAX_MEMBER_NAME_BYTES || !name.is_ascii() {
        return Err(invalid(
            "tool member name is outside the normalized ASCII profile",
        ));
    }
    for component in name.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.ends_with('.')
            || !component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(invalid(
                "tool member name is not a normalized relative file path",
            ));
        }
        let stem = component.split('.').next().unwrap_or_default();
        if ["con", "prn", "aux", "nul", "conin$", "conout$"]
            .iter()
            .any(|reserved| stem.eq_ignore_ascii_case(reserved))
            || (stem.len() == 4
                && (stem[..3].eq_ignore_ascii_case("com") || stem[..3].eq_ignore_ascii_case("lpt"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        {
            return Err(invalid("tool member name contains a Windows device alias"));
        }
    }
    Ok(())
}

fn invalid(message: &str) -> ProcessError {
    ProcessError::InvalidInput(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;

    fn member(role: AdapterToolMemberRole, name: &str, size: u64) -> AdapterToolMember {
        AdapterToolMember::new(
            role,
            name.to_owned(),
            std::env::temp_dir().join(name),
            size,
            AdapterExecutableDigest::from_bytes([role.tag(); 32]),
        )
        .expect("fixture member validates")
    }

    fn members() -> Vec<AdapterToolMember> {
        vec![
            member(AdapterToolMemberRole::NodeExecutable, "node.exe", 10),
            member(AdapterToolMemberRole::Driver, "driver.js", 20),
            member(AdapterToolMemberRole::Compiler, "lib/typescript.js", 30),
        ]
    }

    #[test]
    fn bundle_names_refuse_traversal_devices_and_windows_aliases() {
        for name in [
            "",
            "/a",
            "../a",
            "a/../b",
            "a//b",
            "a\\b",
            "a:",
            "a.",
            "a ",
            "NUL.js",
            "x/COM1",
            "x/Lpt9.d.ts",
            "\u{212a}.js",
        ] {
            assert!(validate_member_name(name).is_err(), "{name:?}");
        }
        assert!(validate_member_name("lib/lib.es5.d.ts").is_ok());
        for name in ["NODE.EXE", "lib", "lib/typescript.js/child"] {
            let mut rows = members();
            rows.push(member(AdapterToolMemberRole::Declaration, name, 1));
            assert!(
                AdapterToolBundle::new(rows, &Cancellation::new()).is_err(),
                "{name}"
            );
        }
        let mut rows = members();
        rows.push(member(
            AdapterToolMemberRole::Declaration,
            "LIB/types.d.ts",
            1,
        ));
        assert!(AdapterToolBundle::new(rows, &Cancellation::new()).is_err());
    }

    #[test]
    fn bundle_identity_is_order_and_install_path_independent_but_content_bound() {
        let original = AdapterToolBundle::new(members(), &Cancellation::new()).unwrap();
        let mut reordered = members();
        reordered.reverse();
        for row in &mut reordered {
            row.source = std::env::temp_dir().join("relocated").join(row.name());
        }
        let relocated = AdapterToolBundle::new(reordered, &Cancellation::new()).unwrap();
        assert_eq!(original.fingerprint(), relocated.fingerprint());
        assert_eq!(original.total_bytes(), 60);
        assert_eq!(
            NODE_LOADER_ARGUMENTS,
            ["--preserve-symlinks-main", "--preserve-symlinks"]
        );
        let mut legacy = blake3::Hasher::new();
        legacy.update(b"rootlight-adapter-tool-bundle/1\0");
        for row in original.members() {
            legacy.update(&[row.role.tag()]);
            legacy.update(&u64::try_from(row.name.len()).unwrap().to_le_bytes());
            legacy.update(row.name.as_bytes());
            legacy.update(&row.declared_bytes.to_le_bytes());
            legacy.update(&row.digest.as_bytes());
        }
        assert_ne!(
            original.fingerprint(),
            *legacy.finalize().as_bytes(),
            "loader policy participates in the bundle fingerprint"
        );
        let mut changed = members();
        changed[1].digest = AdapterExecutableDigest::from_bytes([99; 32]);
        assert_ne!(
            original.fingerprint(),
            AdapterToolBundle::new(changed, &Cancellation::new())
                .unwrap()
                .fingerprint()
        );
        let mut alias = members();
        alias[1].source = alias[0].source.clone();
        assert!(AdapterToolBundle::new(alias, &Cancellation::new()).is_err());
    }

    #[test]
    fn bundle_roles_byte_ceiling_and_cancellation_fail_closed() {
        let mut absent = members();
        absent.pop();
        assert!(AdapterToolBundle::new(absent, &Cancellation::new()).is_err());
        let mut oversized = members();
        for row in &mut oversized {
            row.declared_bytes = MAX_ADAPTER_EXECUTABLE_BYTES;
        }
        assert!(AdapterToolBundle::new(oversized, &Cancellation::new()).is_err());
        let cancelled = Cancellation::new();
        cancelled.cancel(CancellationReason::Shutdown);
        assert!(matches!(
            AdapterToolBundle::new(members(), &cancelled),
            Err(ProcessError::Cancelled(_))
        ));
        let excessive = vec![
            member(AdapterToolMemberRole::Declaration, "same.d.ts", 1);
            MAX_ADAPTER_TOOL_MEMBERS + 1
        ];
        assert!(AdapterToolBundle::new(excessive, &Cancellation::new()).is_err());
    }

    #[test]
    fn command_keeps_node_identity_separate_and_literal_path_fence_intact() {
        let bundle = AdapterToolBundle::new(members(), &Cancellation::new()).unwrap();
        let node = bundle.executable();
        let command = super::super::AdapterProcessCommand::new(node.source(), 1, 1, 1)
            .unwrap()
            .expected_executable_digest(node.digest())
            .with_tool_bundle(bundle.clone())
            .unwrap();
        assert!(command.clone().arg("--source=../repository.ts").is_err());
        assert!(command.arg("--session").is_ok());
        assert!(
            super::super::AdapterProcessCommand::new(node.source(), 1, 1, 1)
                .unwrap()
                .expected_executable_digest(AdapterExecutableDigest::from_bytes([99; 32]))
                .with_tool_bundle(bundle)
                .is_err()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn bundle_launch_is_explicitly_unsupported_before_source_open_on_other_platforms() {
        let bundle = AdapterToolBundle::new(members(), &Cancellation::new()).unwrap();
        let node = bundle.executable();
        let command = super::super::AdapterProcessCommand::new(node.source(), 1, 1, 1)
            .unwrap()
            .expected_executable_digest(node.digest())
            .with_tool_bundle(bundle)
            .unwrap();
        let limits =
            super::super::AdapterSandboxLimits::new(1, std::time::Duration::from_secs(1)).unwrap();
        assert!(matches!(
            super::super::spawn_isolated_adapter(command, limits),
            Err(ProcessError::UnsupportedPlatform)
        ));
    }
}
