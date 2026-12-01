//! Compiler captures use the native adapter boundary and immutable tool members.
//! Captured programs describe their declared compiler scope, never whole-build authority.

use std::{
    io::Read as _,
    thread,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::GenerationBoundSnapshot;
use rootlight_cancel::{Cancellation, Cancelled};
use rootlight_crypto::Sha256;
use rootlight_ids::{ContentHash, content_hash};
use rootlight_ir::SourceRef;
use rootlight_sandbox::{
    AdapterExecutableDigest, AdapterNodeHeapPolicy, AdapterProcessCommand, AdapterSandboxLimits,
    AdapterToolBundle, AdapterToolMemberRole, spawn_isolated_adapter_with_cancellation,
};

use crate::typescript_program::{
    ReviewedVueCompilerContext, ReviewedVueCompilerEndpoint,
    TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA, TypeScriptProgramCaptureResponse,
    TypeScriptProgramError, TypeScriptProgramFailureCode, TypeScriptProgramLookupEncoding,
    TypeScriptProgramRequest, TypeScriptProgramResult, decode_typescript_program_failure,
    decode_typescript_program_result,
};
use crate::{AdapterHostError, IsolationReport, process};

const DIAGNOSTIC_BYTES: usize = 64 * 1024;
pub(crate) const MAX_WALL_TIME: Duration = Duration::from_secs(300);
const DRIVER: &[u8] = include_bytes!("../typescript-program-driver.cjs");
const VUE_COMPILER_ARG: &str = "--rootlight-reviewed-vue-compiler";
const REVIEWED_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    209_037,
    [
        0xa4, 0x72, 0xdd, 0xb1, 0xbd, 0x5f, 0xd7, 0xba, 0x19, 0x7e, 0xf9, 0xdd, 0x48, 0xca, 0xbd,
        0x21, 0xb5, 0xa1, 0x57, 0x15, 0x72, 0x3a, 0x1b, 0xd9, 0x34, 0xee, 0xc4, 0xdc, 0x9a, 0xc6,
        0xd6, 0x72,
    ],
);
const PREVIOUS_CONFIGURED_EXPORT_MEMBER_DRIVER: (u64, [u8; 32]) = (
    205_161,
    [
        0x80, 0x08, 0xe5, 0xda, 0x1c, 0x04, 0xcb, 0x23, 0xbb, 0x14, 0xa0, 0x9e, 0xa8, 0x48, 0xbb,
        0x90, 0x0b, 0x69, 0x82, 0xe4, 0x07, 0xe4, 0x90, 0x97, 0x71, 0x71, 0x53, 0x15, 0xcc, 0x51,
        0x75, 0x5f,
    ],
);
const PREVIOUS_CONFIGURED_ASSIGNMENT_DRIVER: (u64, [u8; 32]) = (
    203_861,
    [
        0x65, 0xfc, 0x2e, 0xd2, 0x0b, 0xcd, 0x7d, 0x91, 0x06, 0x4c, 0x15, 0x9e, 0xfd, 0x87, 0xfb,
        0x37, 0xe8, 0xc1, 0xec, 0x65, 0xcc, 0x5b, 0x32, 0x25, 0x25, 0x94, 0x42, 0x07, 0xc2, 0x96,
        0x25, 0xa3,
    ],
);
const PREVIOUS_CONFIGURED_COMPUTED_MEMBER_DRIVER: (u64, [u8; 32]) = (
    202_039,
    [
        0xe0, 0x03, 0xe1, 0xd9, 0xb1, 0x12, 0x38, 0x09, 0x5f, 0x62, 0xf9, 0xa1, 0x3e, 0x48, 0x6a,
        0x23, 0xa1, 0xe1, 0xaa, 0x6e, 0xc7, 0xc3, 0x8e, 0xd6, 0x51, 0x4a, 0x01, 0x6d, 0x32, 0xb8,
        0xb4, 0x68,
    ],
);
const PREVIOUS_CONFIGURED_MEMBER_SET_DRIVER: (u64, [u8; 32]) = (
    201_014,
    [
        0x55, 0xaf, 0xac, 0x78, 0x86, 0xd4, 0xa2, 0x45, 0xc2, 0x14, 0x2a, 0xe0, 0x17, 0x11, 0xa4,
        0x3e, 0x19, 0x21, 0xaf, 0xa1, 0x75, 0xa8, 0x3d, 0xe1, 0xdb, 0x87, 0xb2, 0x8b, 0xdd, 0xa6,
        0x8a, 0x9a,
    ],
);
const PREVIOUS_CONFIGURED_MEMBER_DRIVER: (u64, [u8; 32]) = (
    199_546,
    [
        0x08, 0x5d, 0xa8, 0x36, 0x15, 0x6e, 0x20, 0xaa, 0xb5, 0xed, 0x1b, 0x82, 0x05, 0xa5, 0x84,
        0xb5, 0xd1, 0xef, 0x45, 0x5a, 0xee, 0x25, 0x0c, 0xff, 0xe3, 0x4c, 0xee, 0x2a, 0x2e, 0x77,
        0x89, 0xd7,
    ],
);
const PREVIOUS_CONFIGURED_CALL_DRIVER: (u64, [u8; 32]) = (
    195_214,
    [
        0xc1, 0xae, 0x35, 0x9c, 0x69, 0x04, 0xd2, 0x15, 0x14, 0x56, 0xa0, 0xc2, 0x34, 0x91, 0x25,
        0x18, 0xa6, 0x38, 0x67, 0xcb, 0xfb, 0xd2, 0x8d, 0xb1, 0xcd, 0x62, 0xf1, 0x62, 0xff, 0xcb,
        0x93, 0x0d,
    ],
);
const PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    188_901,
    [
        0x46, 0xcb, 0xa0, 0x5d, 0x66, 0x6d, 0x0e, 0x7c, 0xc7, 0x36, 0x33, 0xbb, 0x13, 0xf0, 0x55,
        0x3c, 0x60, 0x49, 0x43, 0x4e, 0xe6, 0x92, 0xc1, 0x53, 0x30, 0xa3, 0x60, 0x27, 0x73, 0x64,
        0x88, 0xd9,
    ],
);
const PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    183_501,
    [
        0xe8, 0x60, 0x56, 0x35, 0x1d, 0x50, 0x96, 0x30, 0x0f, 0x28, 0xdd, 0x55, 0xd5, 0xc0, 0x7e,
        0x14, 0xa7, 0x44, 0x45, 0xbd, 0xd9, 0xc3, 0x2b, 0x9f, 0xee, 0xef, 0x19, 0x6f, 0x94, 0xb7,
        0x41, 0xa8,
    ],
);
const PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    179_184,
    [
        0x22, 0xd7, 0xaf, 0x1a, 0xe7, 0xef, 0x4f, 0x2c, 0x18, 0xba, 0x69, 0xd0, 0xef, 0x99, 0x15,
        0xc0, 0x1d, 0x1c, 0x68, 0xf9, 0x9a, 0x49, 0x8a, 0x9a, 0xa6, 0xbd, 0x6f, 0x1c, 0xde, 0xef,
        0x11, 0x2e,
    ],
);
const PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    179_239,
    [
        0xc3, 0xf6, 0x90, 0x09, 0x45, 0xef, 0xdb, 0x64, 0x3e, 0x76, 0x5f, 0x10, 0x67, 0x46, 0x6d,
        0x60, 0xad, 0x87, 0xa5, 0xff, 0x9b, 0xc0, 0xb6, 0x86, 0x56, 0x15, 0xf9, 0x99, 0xbf, 0x5e,
        0x6d, 0x81,
    ],
);
const PREVIOUS_STAR_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    174_370,
    [
        0xbf, 0x9b, 0x22, 0xbf, 0x88, 0x93, 0x3f, 0x36, 0xb9, 0x6a, 0x8b, 0xa6, 0x8f, 0xfa, 0x07,
        0x47, 0x87, 0xdb, 0xe9, 0x20, 0x0a, 0xf4, 0x46, 0x67, 0x3b, 0x2a, 0xd1, 0xa0, 0x55, 0xbd,
        0x2f, 0x53,
    ],
);
const PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    163_865,
    [
        0xe1, 0x73, 0xc1, 0x39, 0xb5, 0xbc, 0x55, 0x6f, 0xe3, 0x93, 0x1f, 0x7c, 0x1b, 0x2f, 0xb5,
        0xf3, 0x53, 0xd4, 0xdd, 0x70, 0xaa, 0xa3, 0x69, 0x5f, 0x26, 0x2f, 0x09, 0xd9, 0x54, 0x3b,
        0xa8, 0xc1,
    ],
);
const PREVIOUS_CALL_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    154_403,
    [
        0x07, 0x22, 0xa7, 0x2f, 0xe8, 0x4c, 0x97, 0x18, 0x40, 0x6d, 0xe2, 0x6f, 0xa5, 0x73, 0xaa,
        0x0e, 0x6d, 0x7e, 0x66, 0x70, 0x2a, 0x28, 0x7d, 0x97, 0x98, 0xb2, 0xfd, 0x21, 0x26, 0x21,
        0x64, 0x36,
    ],
);
const PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    121_163,
    [
        0x10, 0x94, 0x7f, 0x89, 0xcf, 0xba, 0x02, 0x47, 0x09, 0x0b, 0x8b, 0x92, 0xee, 0xed, 0x5a,
        0xd8, 0x2e, 0xb2, 0x1a, 0x3f, 0xf3, 0x15, 0x4e, 0x0c, 0x69, 0x34, 0x62, 0x70, 0x73, 0x84,
        0x2b, 0x98,
    ],
);
const PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER: (u64, [u8; 32]) = (
    114_567,
    [
        0x56, 0x57, 0xe5, 0xe4, 0x9b, 0xbd, 0xad, 0x39, 0x41, 0xa7, 0xbe, 0x30, 0xac, 0x7c, 0x4a,
        0xe0, 0x7c, 0x43, 0xe0, 0x79, 0x20, 0x7e, 0x5d, 0x21, 0x98, 0x8d, 0xe9, 0xd4, 0x19, 0xb2,
        0xdc, 0x29,
    ],
);
const PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER: (u64, [u8; 32]) = (
    112_212,
    [
        0x58, 0x95, 0x05, 0x23, 0xaf, 0x3c, 0x0a, 0x10, 0x53, 0xf4, 0xbc, 0xfd, 0x58, 0xa0, 0x35,
        0xec, 0x92, 0x31, 0xb8, 0xe5, 0x65, 0x63, 0xd2, 0x89, 0xbd, 0x21, 0x24, 0xc3, 0xa6, 0xcd,
        0x5a, 0x80,
    ],
);
// Previously authorized bundles retain their exact driver identities.
const LEGACY_DRIVERS: [(u64, [u8; 32]); 3] = [
    (
        44_247,
        [
            0x46, 0xcb, 0x42, 0x65, 0x9b, 0x37, 0x14, 0xd8, 0xb8, 0x14, 0xd8, 0xb3, 0x09, 0x11,
            0x17, 0x16, 0x2b, 0x1f, 0x71, 0xec, 0xad, 0x72, 0x78, 0xb7, 0x59, 0xce, 0x28, 0xf0,
            0x49, 0x34, 0x8a, 0x35,
        ],
    ),
    (
        48_405,
        [
            0x53, 0x3e, 0xc8, 0x48, 0x9e, 0x8b, 0x2a, 0x9c, 0x68, 0xcf, 0x49, 0x34, 0x75, 0x57,
            0xb6, 0xa9, 0x8a, 0x9e, 0xad, 0xed, 0xcf, 0xcd, 0x37, 0xdc, 0x12, 0x53, 0xed, 0x7d,
            0x8f, 0xc1, 0x44, 0x7d,
        ],
    ),
    (
        61_301,
        [
            0x52, 0x7f, 0xd6, 0x59, 0xe4, 0x9d, 0x5c, 0x0b, 0x28, 0x5d, 0x50, 0x0d, 0x68, 0x82,
            0xc9, 0xe3, 0x68, 0x48, 0xbd, 0xb5, 0x48, 0xc5, 0xe5, 0x82, 0x19, 0xf9, 0x65, 0x01,
            0x9e, 0xf6, 0xff, 0xa6,
        ],
    ),
];
const LEGACY_OCCUPANCY_DRIVER: (u64, [u8; 32]) = (
    62_693,
    [
        0x28, 0xb6, 0x9a, 0x67, 0x1d, 0x76, 0x8c, 0x99, 0x9b, 0xbf, 0x65, 0x4d, 0xf5, 0x62, 0xa7,
        0x32, 0xe6, 0x25, 0x9d, 0x46, 0x61, 0x14, 0x4a, 0x88, 0xd2, 0x26, 0xc8, 0x61, 0xac, 0xb4,
        0x4a, 0xd3,
    ],
);

const PREVIOUS_INTERNED_DRIVER: (u64, [u8; 32]) = (
    64_337,
    [
        0x08, 0x80, 0xc2, 0x36, 0xb3, 0xc3, 0x52, 0x63, 0xb5, 0x67, 0x26, 0x7a, 0x3d, 0xd1, 0x70,
        0x26, 0xfb, 0x9d, 0x88, 0x33, 0xdf, 0x83, 0x09, 0x79, 0xe3, 0x41, 0x06, 0x71, 0x38, 0x06,
        0x4e, 0xc6,
    ],
);

const PREVIOUS_UMD_INTERNED_DRIVER: (u64, [u8; 32]) = (
    69_502,
    [
        0x98, 0x5b, 0xf8, 0xbe, 0x24, 0x81, 0x67, 0x3c, 0x57, 0x49, 0x73, 0x2a, 0x34, 0xfb, 0x5d,
        0x70, 0x1c, 0x24, 0x9d, 0xa1, 0x3f, 0xf4, 0xe6, 0x7d, 0x4a, 0x4f, 0xe8, 0x60, 0x6b, 0x16,
        0x5c, 0x04,
    ],
);

const PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER: (u64, [u8; 32]) = (
    73_377,
    [
        0xf2, 0x4c, 0x33, 0x21, 0x3d, 0xed, 0x2e, 0x3a, 0xe8, 0xd1, 0xb2, 0x47, 0x91, 0x2b, 0x5f,
        0x6c, 0xf8, 0x90, 0x15, 0xf8, 0x93, 0x0d, 0x49, 0x97, 0x02, 0x1e, 0x03, 0x3b, 0xdf, 0x52,
        0xa9, 0x74,
    ],
);

const PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER: (u64, [u8; 32]) = (
    78_090,
    [
        0x75, 0xdd, 0x43, 0x69, 0xc2, 0x6b, 0x60, 0xc0, 0x55, 0xbe, 0xc4, 0x17, 0x1f, 0x87, 0xc8,
        0x9d, 0xa0, 0x74, 0x37, 0x4e, 0xdd, 0xcf, 0x5e, 0x70, 0x09, 0xa2, 0x33, 0xac, 0x7f, 0xd8,
        0x00, 0x91,
    ],
);

const PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER: (u64, [u8; 32]) = (
    81_374,
    [
        0xfb, 0x94, 0xd1, 0xf0, 0xec, 0xdb, 0x11, 0x97, 0x80, 0x0e, 0x29, 0x48, 0x91, 0x5f, 0xfb,
        0x20, 0x13, 0x38, 0xc0, 0xeb, 0xe5, 0x06, 0x3c, 0xa9, 0x9b, 0x24, 0x2e, 0xb6, 0xeb, 0xb6,
        0x9e, 0x2c,
    ],
);

const PREVIOUS_INTERSECTION_INTERNED_DRIVER: (u64, [u8; 32]) = (
    85_827,
    [
        0xb3, 0xca, 0xe5, 0x25, 0x3e, 0x59, 0xad, 0x82, 0x48, 0x6e, 0xbd, 0x4e, 0xdc, 0x20, 0x82,
        0x41, 0x01, 0xc5, 0xe4, 0x8a, 0xfa, 0x9a, 0x42, 0xa2, 0x61, 0x64, 0x0b, 0x7b, 0xa4, 0x20,
        0x3c, 0x20,
    ],
);

const PREVIOUS_CLASS_FIELD_INTERNED_DRIVER: (u64, [u8; 32]) = (
    83_657,
    [
        0x20, 0x3d, 0x01, 0x18, 0x0f, 0xa3, 0x42, 0x4d, 0xc9, 0x6f, 0xf8, 0x72, 0x37, 0xf8, 0x40,
        0xd4, 0xd1, 0x9f, 0xa0, 0x6c, 0x22, 0x42, 0xac, 0xa9, 0x02, 0xbc, 0x3f, 0xc8, 0x49, 0xa4,
        0x60, 0x74,
    ],
);

const PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER: (u64, [u8; 32]) = (
    96_510,
    [
        0x8f, 0xf5, 0x27, 0xd1, 0x4b, 0xff, 0xcf, 0x47, 0xab, 0x5f, 0xd0, 0xfe, 0x6b, 0x7a, 0x5e,
        0x74, 0xdf, 0x1c, 0xd4, 0x71, 0xc0, 0x70, 0x2d, 0x83, 0x85, 0x74, 0xe0, 0xfe, 0xad, 0xf2,
        0x39, 0x91,
    ],
);

const PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER: (u64, [u8; 32]) = (
    90_131,
    [
        0x61, 0xe4, 0xcd, 0x74, 0x9f, 0xb4, 0xd8, 0x17, 0xbc, 0xe8, 0x67, 0xca, 0x31, 0x22, 0x5a,
        0xa2, 0xb9, 0x47, 0x35, 0xc6, 0x4c, 0xa1, 0xf8, 0xcd, 0x94, 0xd6, 0xd0, 0x58, 0x41, 0xfa,
        0xbc, 0x0f,
    ],
);

/// Returns the exact first-party driver bytes for new authorized bundles.
///
/// Installed or operation-owned staging may persist these bytes. The backend
/// rejects replacement driver content even when a manifest supplies its digest.
#[must_use]
pub const fn typescript_program_driver_source() -> &'static [u8] {
    DRIVER
}

/// Failure to admit, execute or validate one fixed compiler capture.
#[derive(Debug, thiserror::Error)]
pub enum TypeScriptProgramExecutionError {
    /// The declared compiler inputs do not match the authorized bundle.
    #[error("typescript compiler tool bundle differs from the declared input")]
    ToolBundle,
    /// The captured request or response violates its typed contract.
    #[error(transparent)]
    Program(#[from] TypeScriptProgramError),
    /// Native isolation, cancellation or bounded process I/O failed.
    #[error(transparent)]
    Host(#[from] AdapterHostError),
    /// The correlated fixed driver returned a known failure category.
    #[error("typescript compiler capture failed: {0:?}")]
    Worker(TypeScriptProgramFailureCode),
    /// A caller-owned diagnostic sink could not retain the bounded response.
    #[error("typescript compiler response observation failed")]
    Observation,
}

/// A validated capture and isolation evidence from the exact producing process.
#[derive(Debug)]
pub struct IsolatedTypeScriptProgram {
    capture: TypeScriptProgramResult,
    response: Option<TypeScriptProgramCaptureResponse>,
    interned: bool,
    isolation: IsolationReport,
    bundle_digest: [u8; 32],
    executable_digest: AdapterExecutableDigest,
}

impl IsolatedTypeScriptProgram {
    /// Returns the compiler-only result; this is not a build-context certificate.
    #[must_use]
    pub const fn capture(&self) -> &TypeScriptProgramResult {
        &self.capture
    }

    /// Returns the exact validated stdout for an opted-in interned lookup capture.
    #[must_use]
    pub fn into_interned_response(self) -> Option<Vec<u8>> {
        self.interned
            .then_some(self.response)
            .flatten()
            .map(TypeScriptProgramCaptureResponse::into_bytes)
    }

    /// Moves the approved native stdout and its checked execution scope.
    ///
    /// A stock response remains available through the existing codec paths.
    #[must_use]
    pub fn take_reviewed_vue_response(&mut self) -> Option<TypeScriptProgramCaptureResponse> {
        if self.response.as_ref()?.has_reviewed_vue() {
            self.response.take()
        } else {
            None
        }
    }

    /// Returns the enforcement evidence attached to this native process.
    #[must_use]
    pub const fn isolation(&self) -> &IsolationReport {
        &self.isolation
    }

    /// Returns the complete interpreter/driver/compiler/declaration fingerprint.
    #[must_use]
    pub const fn bundle_digest(&self) -> [u8; 32] {
        self.bundle_digest
    }

    /// Returns the actual Node executable identity, independently of the bundle.
    #[must_use]
    pub const fn executable_digest(&self) -> AdapterExecutableDigest {
        self.executable_digest
    }
}

// Layout validation limits interned requests to the exact interned-capable drivers.
// Keep the execution cap separate from loader arguments and immutable bundle identity.
pub(crate) fn node_heap_policy(
    request: &TypeScriptProgramRequest,
) -> Option<AdapterNodeHeapPolicy> {
    (request.lookup_encoding == Some(TypeScriptProgramLookupEncoding::Interned))
        .then_some(AdapterNodeHeapPolicy::ThreeQuarterOldSpace)
}

/// Captures declared TypeScript programs using a host-authorized fixed tool bundle.
///
/// The host must authorize Node, the Root-owned driver and the exact compiler
/// installation independently of analyzed input. Their integrity metadata does
/// not authorize arbitrary caller-selected code. Sources and configurations cross
/// only as captured data; no repository path enters command arguments. Every
/// declaration text must match its admitted immutable tool member. This backend
/// currently requires Windows native tool-bundle isolation; unsupported platforms
/// refuse the operation without relaxing the ordinary adapter contract.
///
/// The caller supplies measured memory/CPU budgets and a bounded wall allowance.
/// All required native controls, response correlation and snapshot witnesses are
/// checked before the capture is returned. No resolver gap is changed here.
///
/// # Errors
/// Returns tool identity, request/output validation, isolation, quota, process or
/// cancellation failures. Untrusted stderr is not copied into public diagnostics.
pub fn execute_isolated_typescript_program(
    bundle: AdapterToolBundle,
    request: &TypeScriptProgramRequest,
    limits: AdapterSandboxLimits,
    wall_time: Duration,
    cancellation: &Cancellation,
) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
    execute_isolated_typescript_program_observed(
        bundle,
        request,
        limits,
        wall_time,
        cancellation,
        |_| Ok(()),
    )
}

/// Executes a compiler capture and observes its bounded raw response for diagnostics.
///
/// `observe` runs in the parent only after native completion and cleanup, before
/// response validation. Its bytes can contain rejected output: retaining them does
/// not authenticate a compiler result. Use an explicit host-owned diagnostic sink,
/// never a repository-selected output path. All ordinary execution and validation
/// requirements documented on [`execute_isolated_typescript_program`] still apply.
///
/// # Errors
/// Returns the same execution/validation failures, or an observation I/O failure.
pub fn execute_isolated_typescript_program_observed(
    bundle: AdapterToolBundle,
    request: &TypeScriptProgramRequest,
    limits: AdapterSandboxLimits,
    wall_time: Duration,
    cancellation: &Cancellation,
    observe: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
    execute_isolated_typescript_program_in_mode(
        bundle,
        request,
        limits,
        wall_time,
        None,
        cancellation,
        observe,
    )
}

pub(crate) fn execute_isolated_typescript_program_with_vue_approval(
    bundle: AdapterToolBundle,
    request: &TypeScriptProgramRequest,
    limits: AdapterSandboxLimits,
    wall_time: Duration,
    approval: Option<&VueCompilerApproval>,
    cancellation: &Cancellation,
) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
    execute_isolated_typescript_program_in_mode(
        bundle,
        request,
        limits,
        wall_time,
        approval,
        cancellation,
        |_| Ok(()),
    )
}

fn execute_isolated_typescript_program_in_mode(
    bundle: AdapterToolBundle,
    request: &TypeScriptProgramRequest,
    limits: AdapterSandboxLimits,
    wall_time: Duration,
    approval: Option<&VueCompilerApproval>,
    cancellation: &Cancellation,
    mut observe: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
    cancellation.check().map_err(AdapterHostError::from)?;
    if wall_time.is_zero() || wall_time > MAX_WALL_TIME {
        return Err(AdapterHostError::Limit.into());
    }
    let packet = request.encode(cancellation)?;
    let bundle_digest = bundle.fingerprint();
    if request.bundle_digest() != blake3::Hash::from(bundle_digest).to_hex().as_str() {
        return Err(TypeScriptProgramExecutionError::ToolBundle);
    }
    validate_tool_layout(&bundle, request, cancellation)?;
    let approval = approved_vue_driver(&bundle, approval);
    let executable = bundle
        .members()
        .iter()
        .find(|member| member.role() == AdapterToolMemberRole::NodeExecutable)
        .ok_or(TypeScriptProgramExecutionError::ToolBundle)?;
    let executable_digest = executable.digest();
    let command = AdapterProcessCommand::new(
        executable.source(),
        packet.len(),
        request.output_limit(),
        DIAGNOSTIC_BYTES,
    )
    .map_err(process::map_process_spawn_error)?
    .expected_executable_digest(executable_digest)
    .with_tool_bundle(bundle)
    .map_err(process::map_process_spawn_error)?;
    let command = if let Some(policy) = node_heap_policy(request) {
        command
            .with_node_heap_policy(policy)
            .map_err(process::map_process_spawn_error)?
    } else {
        command
    };
    let command = if let Some(approval) = approval {
        approval
            .arguments()
            .iter()
            .try_fold(command, AdapterProcessCommand::arg)
            .map_err(process::map_process_spawn_error)?
    } else {
        command
    };
    let mut child = spawn_isolated_adapter_with_cancellation(command, limits, cancellation)
        .map_err(process::map_process_spawn_error)?;
    let isolation = IsolationReport::from_process(child.report());
    if !isolation.permits_deep_adapter() {
        process::terminate_and_reap(&child);
        return Err(AdapterHostError::IsolationEvidence.into());
    }
    let stdin = child.take_stdin().ok_or(AdapterHostError::ProcessIo)?;
    let mut stdout = child.take_stdout().ok_or(AdapterHostError::ProcessIo)?;
    let stderr = child.take_stderr().ok_or(AdapterHostError::ProcessIo)?;
    let output_limit = request.output_limit();
    let output_reader = thread::Builder::new()
        .name("rootlight-typescript-stdout".to_owned())
        .spawn(move || {
            let mut output = Vec::new();
            stdout
                .read_to_end(&mut output)
                .map_err(|_| AdapterHostError::ProcessIo)?;
            if output.len() > output_limit {
                return Err(AdapterHostError::ProjectOutputLimit);
            }
            Ok(output)
        })
        .map_err(|_| {
            process::terminate_and_reap(&child);
            AdapterHostError::ProcessIo
        })?;
    let diagnostics = process::spawn_diagnostic_reader(stderr, &child)?;
    let writer = process::spawn_writer(stdin, packet, &child)?;
    let deadline = Instant::now()
        .checked_add(wall_time)
        .ok_or(AdapterHostError::Limit)?;
    let status = match process::poll_process(&mut child, deadline, cancellation) {
        Ok(status) => status,
        Err(error) => {
            process::terminate_and_reap(&child);
            drop(child);
            let _ = process::join_worker(writer);
            let _ = process::join_adapter_worker(output_reader);
            let _ = process::join_worker(diagnostics);
            return Err(error.into());
        }
    };
    let written = process::join_worker(writer);
    let output = process::join_adapter_worker(output_reader);
    let diagnostic = process::join_worker(diagnostics);
    child
        .wait_empty(process::reap_deadline())
        .map_err(|_| AdapterHostError::Process)?;
    cancellation.check().map_err(AdapterHostError::from)?;
    let output = output?;
    let diagnostic = diagnostic?;
    observe(&output).map_err(|_| TypeScriptProgramExecutionError::Observation)?;
    if !status.success() {
        if diagnostic.is_empty()
            && let Ok(failure) = decode_typescript_program_failure(request, &output, cancellation)
        {
            return Err(TypeScriptProgramExecutionError::Worker(failure.code));
        }
        return Err(AdapterHostError::ProcessFailed.into());
    }
    if !diagnostic.is_empty() {
        return Err(AdapterHostError::ProcessFailed.into());
    }
    written?;
    let (capture, response) =
        complete_native_response(request, output, approval, bundle_digest, cancellation)?;
    Ok(IsolatedTypeScriptProgram {
        capture,
        response,
        interned: request.lookup_encoding.is_some(),
        isolation,
        bundle_digest,
        executable_digest,
    })
}

fn complete_native_response(
    request: &TypeScriptProgramRequest,
    output: Vec<u8>,
    approval: Option<&VueCompilerApproval>,
    bundle_digest: [u8; 32],
    cancellation: &Cancellation,
) -> Result<
    (
        TypeScriptProgramResult,
        Option<TypeScriptProgramCaptureResponse>,
    ),
    TypeScriptProgramExecutionError,
> {
    let capture = decode_typescript_program_result(request, &output, cancellation)?;
    let witnessed = join_vue_template_response(&capture, approval, cancellation)?;
    let response = if let (Some(approval), true) = (approval, witnessed) {
        Some(approval.seal(output, bundle_digest, cancellation)?)
    } else {
        request
            .lookup_encoding
            .is_some()
            .then(|| TypeScriptProgramCaptureResponse::stock(output))
    };
    Ok((capture, response))
}

pub(crate) struct VueCompilerApproval {
    virtual_paths: [String; 3],
    sha256: [[u8; 32]; 3],
    sources: [SourceRef; 3],
    executor: ContentHash,
}

impl VueCompilerApproval {
    pub(crate) fn from_snapshots(
        request: &TypeScriptProgramRequest,
        snapshots: [&GenerationBoundSnapshot<'_>; 3],
        executor: ContentHash,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, Cancelled> {
        let mut sha256 = [[0; 32]; 3];
        for (snapshot, digest) in snapshots.iter().zip(&mut sha256) {
            cancellation.check()?;
            let path = snapshot.path().as_str();
            let Some(input) = request.sources.iter().find(|source| source.path == path) else {
                return Ok(None);
            };
            let current = snapshot.source_ref();
            if input.file_id != current.span().file().to_string()
                || input.content_hash != current.content_hash().to_string()
                || input.text.len() != snapshot.bytes().len()
            {
                return Ok(None);
            }
            let mut sha = Sha256::new();
            for (expected, actual) in snapshot
                .bytes()
                .chunks(4096)
                .zip(input.text.as_bytes().chunks(4096))
            {
                cancellation.check()?;
                if expected != actual {
                    return Ok(None);
                }
                sha.update(expected);
            }
            *digest = sha.finalize();
        }
        let [entry, runtime, compiler] = sha256;
        if entry == runtime || entry == compiler || runtime == compiler {
            return Ok(None);
        }
        Ok(Some(Self {
            virtual_paths: snapshots
                .map(|snapshot| format!("/__rootlight_project__/{}", snapshot.path().as_str())),
            sha256,
            sources: snapshots.map(|snapshot| snapshot.source_ref().clone()),
            executor,
        }))
    }

    fn arguments(&self) -> [String; 4] {
        let [entry, runtime, compiler] = self.sha256.map(|digest| {
            digest
                .into_iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        });
        [VUE_COMPILER_ARG.to_owned(), entry, runtime, compiler]
    }

    fn seal(
        &self,
        output: Vec<u8>,
        bundle: [u8; 32],
        cancellation: &Cancellation,
    ) -> Result<TypeScriptProgramCaptureResponse, TypeScriptProgramError> {
        TypeScriptProgramCaptureResponse::reviewed_vue(
            output,
            ReviewedVueCompilerContext {
                repository: self.sources[0].repository(),
                generation: self.sources[0].generation(),
                executor: self.executor,
                bundle: ContentHash::from_bytes(bundle),
            },
            std::array::from_fn(|index| ReviewedVueCompilerEndpoint {
                virtual_path: self.virtual_paths[index].clone(),
                source: self.sources[index].clone(),
                sha256: self.sha256[index],
            }),
            cancellation,
        )
    }
}

fn driver_identity(bundle: &AdapterToolBundle) -> Option<(u64, [u8; 32])> {
    bundle
        .members()
        .iter()
        .find(|member| member.role() == AdapterToolMemberRole::Driver)
        .map(|member| (member.declared_bytes(), member.digest().as_bytes()))
}

fn embedded_driver_identity() -> (u64, [u8; 32]) {
    (
        u64::try_from(DRIVER.len()).unwrap_or(u64::MAX),
        *content_hash(DRIVER).as_bytes(),
    )
}

fn approved_vue_driver<'a>(
    bundle: &AdapterToolBundle,
    approval: Option<&'a VueCompilerApproval>,
) -> Option<&'a VueCompilerApproval> {
    approval.filter(|_| {
        embedded_driver_identity() == REVIEWED_VUE_COMPILER_DRIVER
            && driver_identity(bundle).is_some_and(|identity| {
                [
                    REVIEWED_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_EXPORT_MEMBER_DRIVER,
                    PREVIOUS_CONFIGURED_ASSIGNMENT_DRIVER,
                    PREVIOUS_CONFIGURED_COMPUTED_MEMBER_DRIVER,
                    PREVIOUS_CONFIGURED_MEMBER_SET_DRIVER,
                    PREVIOUS_CONFIGURED_MEMBER_DRIVER,
                    PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                    PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                    PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                    PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                    PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                    PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                    PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                ]
                .contains(&identity)
            })
    })
}

fn join_vue_template_response(
    result: &TypeScriptProgramResult,
    approval: Option<&VueCompilerApproval>,
    cancellation: &Cancellation,
) -> Result<bool, TypeScriptProgramExecutionError> {
    let mut witnessed = false;
    for program in &result.programs {
        cancellation.check().map_err(AdapterHostError::from)?;
        let Some(rows) = &program.vue_template_witnesses else {
            continue;
        };
        let approval = approval.ok_or(TypeScriptProgramError::Identity)?;
        witnessed = true;
        for row in rows {
            cancellation.check().map_err(AdapterHostError::from)?;
            if [
                row.entry.path.as_str(),
                row.runtime_installer.path.as_str(),
                row.compiler.path.as_str(),
            ] != approval.virtual_paths.each_ref().map(String::as_str)
            {
                return Err(TypeScriptProgramError::Identity.into());
            }
        }
    }
    Ok(witnessed)
}

pub(crate) fn validate_tool_layout(
    bundle: &AdapterToolBundle,
    request: &TypeScriptProgramRequest,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramExecutionError> {
    let mut declarations = 0_usize;
    let occupancy_requested = request.package_context.as_ref().is_some_and(|context| {
        context.schema == TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA
    });
    let interned_requested = request.lookup_encoding.is_some();
    for member in bundle.members() {
        cancellation.check().map_err(AdapterHostError::from)?;
        let expected = match member.role() {
            AdapterToolMemberRole::NodeExecutable => member.name() == "node.exe",
            AdapterToolMemberRole::Driver => {
                let identity = (member.declared_bytes(), member.digest().as_bytes());
                member.name() == "driver.cjs"
                    && ((!interned_requested
                        && (identity == LEGACY_OCCUPANCY_DRIVER
                            || (!occupancy_requested && LEGACY_DRIVERS.contains(&identity))))
                        || [
                            PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                            PREVIOUS_CONFIGURED_CALL_DRIVER,
                            PREVIOUS_CONFIGURED_ASSIGNMENT_DRIVER,
                            PREVIOUS_CONFIGURED_COMPUTED_MEMBER_DRIVER,
                            PREVIOUS_CONFIGURED_MEMBER_SET_DRIVER,
                            PREVIOUS_CONFIGURED_MEMBER_DRIVER,
                            PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                            PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                            PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                            PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                            PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                            PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                            PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                            PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                            PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                            PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
                            PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
                            PREVIOUS_INTERSECTION_INTERNED_DRIVER,
                            PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
                            PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
                            PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
                            PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
                            PREVIOUS_UMD_INTERNED_DRIVER,
                            PREVIOUS_INTERNED_DRIVER,
                            (
                                u64::try_from(DRIVER.len()).unwrap_or(u64::MAX),
                                *content_hash(DRIVER).as_bytes(),
                            ),
                        ]
                        .contains(&identity))
            }
            AdapterToolMemberRole::Compiler => member.name() == "compiler/lib/typescript.js",
            AdapterToolMemberRole::Declaration => {
                declarations += 1;
                let Some(path) = member.name().strip_prefix("compiler/") else {
                    return Err(TypeScriptProgramExecutionError::ToolBundle);
                };
                let mut matches = request
                    .libraries
                    .iter()
                    .filter(|library| library.path == path);
                let Some(library) = matches.next() else {
                    return Err(TypeScriptProgramExecutionError::ToolBundle);
                };
                matches.next().is_none()
                    && path.starts_with("lib/")
                    && path.ends_with(".d.ts")
                    && member.declared_bytes()
                        == u64::try_from(library.text.len()).unwrap_or(u64::MAX)
                    && member.digest().as_bytes()
                        == *content_hash(library.text.as_bytes()).as_bytes()
                    && library.content_hash == content_hash(library.text.as_bytes()).to_string()
            }
        };
        if !expected {
            return Err(TypeScriptProgramExecutionError::ToolBundle);
        }
    }
    if declarations != request.libraries.len() {
        return Err(TypeScriptProgramExecutionError::ToolBundle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_sandbox::AdapterToolMember;

    fn fixture(
        driver_bytes: u64,
        driver_digest: [u8; 32],
    ) -> (AdapterToolBundle, TypeScriptProgramRequest) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let members = [
            (
                AdapterToolMemberRole::NodeExecutable,
                "node.exe",
                "unopened-node.exe",
                1,
                AdapterExecutableDigest::from_bytes([1; 32]),
            ),
            (
                AdapterToolMemberRole::Compiler,
                "compiler/lib/typescript.js",
                "unopened-compiler.js",
                1,
                AdapterExecutableDigest::from_bytes([2; 32]),
            ),
            (
                AdapterToolMemberRole::Driver,
                "driver.cjs",
                "typescript-program-driver.cjs",
                driver_bytes,
                AdapterExecutableDigest::from_bytes(driver_digest),
            ),
        ]
        .into_iter()
        .map(|(role, name, path, bytes, digest)| {
            AdapterToolMember::new(role, name.to_owned(), root.join(path), bytes, digest).unwrap()
        })
        .collect();
        let bundle = AdapterToolBundle::new(members, &Cancellation::new()).unwrap();
        let request = serde_json::from_value(serde_json::json!({
            "schema":"rootlight.typescript_program_request/1","request_id":"driver-authorization",
            "compiler":{"version":"4.9.5","bundle_digest":blake3::Hash::from(bundle.fingerprint()).to_hex().as_str()},
            "profiles":[{"id":"check","config_path":"tsconfig.json","options_overrides":{}}],
            "sources":[{"path":"tsconfig.json","text":"{}","file_id":"config","content_hash":"snapshot-config"}],
            "libraries":[],"limits":{"max_lookups":4096,"max_output_bytes":1048576,"max_program_files":128,"max_programs":1}
        })).unwrap();
        (bundle, request)
    }

    #[test]
    fn tool_layout_admits_the_current_and_exact_legacy_drivers() {
        let cancellation = Cancellation::new();
        let current = (
            u64::try_from(DRIVER.len()).unwrap(),
            *content_hash(DRIVER).as_bytes(),
        );
        for (bytes, digest) in [
            current,
            PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CALL_DRIVER,
            PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
            PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_STAR_VUE_COMPILER_DRIVER,
            PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
            PREVIOUS_CALL_VUE_COMPILER_DRIVER,
            PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
            PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
            PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
            PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
            PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
            PREVIOUS_INTERSECTION_INTERNED_DRIVER,
            PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
            PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
            PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
            PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
            PREVIOUS_UMD_INTERNED_DRIVER,
            PREVIOUS_INTERNED_DRIVER,
            LEGACY_OCCUPANCY_DRIVER,
        ]
        .into_iter()
        .chain(LEGACY_DRIVERS)
        {
            let (bundle, request) = fixture(bytes, digest);
            validate_tool_layout(&bundle, &request, &cancellation).unwrap();
            for (wrong_bytes, wrong_digest) in [(bytes, [9; 32]), (bytes + 1, digest)] {
                let (bundle, request) = fixture(wrong_bytes, wrong_digest);
                assert!(matches!(
                    validate_tool_layout(&bundle, &request, &cancellation),
                    Err(TypeScriptProgramExecutionError::ToolBundle)
                ));
            }
        }
    }

    #[test]
    fn occupancy_and_interned_requests_require_exact_capable_drivers() {
        let cancellation = Cancellation::new();
        let current = (
            u64::try_from(DRIVER.len()).unwrap(),
            *content_hash(DRIVER).as_bytes(),
        );
        for (bytes, digest) in [
            current,
            PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CALL_DRIVER,
            PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
            PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_STAR_VUE_COMPILER_DRIVER,
            PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
            PREVIOUS_CALL_VUE_COMPILER_DRIVER,
            PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
            PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
            PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
            PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
            PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
            PREVIOUS_INTERSECTION_INTERNED_DRIVER,
            PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
            PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
            PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
            PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
            PREVIOUS_UMD_INTERNED_DRIVER,
            PREVIOUS_INTERNED_DRIVER,
            LEGACY_OCCUPANCY_DRIVER,
        ]
        .into_iter()
        .chain(LEGACY_DRIVERS)
        {
            let (bundle, mut request) = fixture(bytes, digest);
            request.package_context = Some(
                serde_json::from_value(serde_json::json!({
                    "schema": TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA,
                    "directories": [], "absent": [], "files": [],
                }))
                .unwrap(),
            );
            let result = validate_tool_layout(&bundle, &request, &cancellation);
            if [
                current,
                PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                PREVIOUS_CONFIGURED_CALL_DRIVER,
                PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
                PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
                PREVIOUS_INTERSECTION_INTERNED_DRIVER,
                PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
                PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
                PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
                PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
                PREVIOUS_UMD_INTERNED_DRIVER,
                PREVIOUS_INTERNED_DRIVER,
                LEGACY_OCCUPANCY_DRIVER,
            ]
            .contains(&(bytes, digest))
            {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(TypeScriptProgramExecutionError::ToolBundle)
                ));
            }
            request.lookup_encoding =
                Some(serde_json::from_value(serde_json::json!("interned")).unwrap());
            assert_eq!(
                validate_tool_layout(&bundle, &request, &cancellation).is_ok(),
                [
                    current,
                    PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_CALL_DRIVER,
                    PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                    PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                    PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                    PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                    PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                    PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                    PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
                    PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
                    PREVIOUS_INTERSECTION_INTERNED_DRIVER,
                    PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
                    PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
                    PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
                    PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
                    PREVIOUS_UMD_INTERNED_DRIVER,
                    PREVIOUS_INTERNED_DRIVER
                ]
                .contains(&(bytes, digest))
            );
        }
    }
    #[test]
    fn node_heap_policy_selects_only_the_exact_interned_compiler_flow() {
        let cancellation = Cancellation::new();
        let current = (
            u64::try_from(DRIVER.len()).unwrap(),
            *content_hash(DRIVER).as_bytes(),
        );
        for (bytes, digest) in [
            current,
            PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CALL_DRIVER,
            PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
            PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
            PREVIOUS_STAR_VUE_COMPILER_DRIVER,
            PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
            PREVIOUS_CALL_VUE_COMPILER_DRIVER,
            PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
            PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
            PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
            PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
            PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
            PREVIOUS_INTERSECTION_INTERNED_DRIVER,
            PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
            PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
            PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
            PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
            PREVIOUS_UMD_INTERNED_DRIVER,
            PREVIOUS_INTERNED_DRIVER,
            LEGACY_OCCUPANCY_DRIVER,
        ]
        .into_iter()
        .chain(LEGACY_DRIVERS)
        {
            let (bundle, mut request) = fixture(bytes, digest);
            validate_tool_layout(&bundle, &request, &cancellation).unwrap();
            assert_eq!(node_heap_policy(&request), None);
            request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
            if [
                current,
                PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                PREVIOUS_CONFIGURED_CALL_DRIVER,
                PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
                PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
                PREVIOUS_INTERSECTION_INTERNED_DRIVER,
                PREVIOUS_CLASS_FIELD_INTERNED_DRIVER,
                PREVIOUS_PARAMETER_PROPERTY_INTERNED_DRIVER,
                PREVIOUS_UMD_CONSTRUCTOR_ALIAS_INTERNED_DRIVER,
                PREVIOUS_EXPORT_EQUALS_INTERNED_DRIVER,
                PREVIOUS_UMD_INTERNED_DRIVER,
                PREVIOUS_INTERNED_DRIVER,
            ]
            .contains(&(bytes, digest))
            {
                validate_tool_layout(&bundle, &request, &cancellation).unwrap();
                let policy = node_heap_policy(&request).unwrap();
                let limits =
                    AdapterSandboxLimits::new(1024 * 1024 * 1024, Duration::from_secs(1)).unwrap();
                assert_eq!(policy.old_space_limit_mib(limits), Some(768));
            } else {
                assert!(matches!(
                    validate_tool_layout(&bundle, &request, &cancellation),
                    Err(TypeScriptProgramExecutionError::ToolBundle)
                ));
            }
        }
    }

    #[test]
    fn reviewed_vue_arguments_require_the_exact_capable_driver_and_remain_pathless() {
        let current = embedded_driver_identity();
        assert_eq!(current, REVIEWED_VUE_COMPILER_DRIVER);
        let approval = VueCompilerApproval {
            virtual_paths: ["entry", "runtime", "compiler"]
                .map(|name| format!("/__rootlight_project__/{name}.ts")),
            sha256: [[0x1a; 32], [0xbc; 32], [0xf9; 32]],
            sources: [1, 2, 3].map(|index| {
                SourceRef::new(
                    rootlight_ids::RepositoryId::from_bytes([1; 16]),
                    rootlight_ids::GenerationId::from_bytes([2; 20]),
                    rootlight_ir::SourceSpan::new(
                        rootlight_ids::FileId::from_bytes([index; 20]),
                        0,
                        1,
                    )
                    .unwrap(),
                    content_hash(&[index]),
                    None,
                )
            }),
            executor: content_hash(b"reviewed driver layout test"),
        };
        let expected = [
            VUE_COMPILER_ARG.to_owned(),
            "1a".repeat(32),
            "bc".repeat(32),
            "f9".repeat(32),
        ];
        for (identity, permits) in [
            (current, true),
            (PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_CONFIGURED_CALL_DRIVER, false),
            (PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_STAR_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_CALL_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER, true),
            (PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER, true),
            (PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER, false),
            (PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER, false),
            (PREVIOUS_CLASS_FIELD_INTERNED_DRIVER, false),
            ((current.0 + 1, current.1), false),
            ((current.0, [3; 32]), false),
            (
                (
                    PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER.0 + 1,
                    PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER.1,
                ),
                false,
            ),
            ((PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER.0, [3; 32]), false),
        ] {
            let (bundle, request) = fixture(identity.0, identity.1);
            assert_eq!(
                validate_tool_layout(&bundle, &request, &Cancellation::new()).is_ok(),
                [
                    current,
                    PREVIOUS_PROJECT_TYPE_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_CALL_DRIVER,
                    PREVIOUS_RUNTIME_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CONFIGURED_CLASS_VUE_COMPILER_DRIVER,
                    PREVIOUS_REEXPORT_VUE_COMPILER_DRIVER,
                    PREVIOUS_STAR_VUE_COMPILER_DRIVER,
                    PREVIOUS_EXPLICIT_VUE_COMPILER_DRIVER,
                    PREVIOUS_CALL_VUE_COMPILER_DRIVER,
                    PREVIOUS_AUGMENTATION_VUE_COMPILER_DRIVER,
                    PREVIOUS_REVIEWED_VUE_COMPILER_DRIVER,
                    PREVIOUS_VUE_TEMPLATE_INTERNED_DRIVER,
                    PREVIOUS_ALIASED_IMPORT_INTERNED_DRIVER,
                    PREVIOUS_PACKAGE_GLOBAL_INTERNED_DRIVER,
                    PREVIOUS_CLASS_FIELD_INTERNED_DRIVER
                ]
                .contains(&identity),
            );
            let selected = approved_vue_driver(&bundle, Some(&approval));
            assert_eq!(
                selected.map(VueCompilerApproval::arguments),
                permits.then_some(expected.clone())
            );
            assert!(approved_vue_driver(&bundle, None).is_none());
            if let Some(selected) = selected {
                let executable = bundle
                    .members()
                    .iter()
                    .find(|member| member.role() == AdapterToolMemberRole::NodeExecutable)
                    .unwrap();
                let command = AdapterProcessCommand::new(executable.source(), 1, 1, 1)
                    .unwrap()
                    .expected_executable_digest(executable.digest())
                    .with_tool_bundle(bundle)
                    .unwrap();
                let command = selected
                    .arguments()
                    .iter()
                    .try_fold(command, AdapterProcessCommand::arg);
                assert!(command.is_ok(), "sandbox rejected pathless host argument");
            }
        }
    }
}
