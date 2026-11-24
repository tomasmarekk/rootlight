//! Carries a native execution's reviewed Vue scope alongside its exact stdout.
//! No request or response field can construct the host-side approval.

use std::fmt;

use rootlight_adapter_sdk::GenerationBoundSnapshot;
use rootlight_cancel::Cancellation;
use rootlight_crypto::Sha256;
use rootlight_ids::{ContentHash, GenerationId, RepositoryId, content_hash};
use rootlight_ir::SourceRef;

use super::TypeScriptProgramError;

/// One physical endpoint of the reviewed entry, runtime and compiler chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedVueCompilerEndpoint {
    /// Virtual project path of the exact selected role.
    pub virtual_path: String,
    /// Exact current full-file physical identity.
    pub source: SourceRef,
    /// SHA-256 passed to the reviewed driver for these same physical bytes.
    pub sha256: [u8; 32],
}

/// Context of the isolated executor that used the reviewed compiler path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewedVueCompilerContext {
    /// Repository that supplied the immutable capture.
    pub repository: RepositoryId,
    /// Generation owning the physical sources.
    pub generation: GenerationId,
    /// Identity of the selected configured native executor.
    pub executor: ContentHash,
    /// Exact immutable interpreter, driver and compiler tool bundle.
    pub bundle: ContentHash,
}

/// Host-issued provenance for a successful reviewed execution.
///
/// The three endpoints are ordered as entry, runtime installer, and compiler.
/// The seal is over raw stdout, including its original wire representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedVueCompilerExecution {
    context: ReviewedVueCompilerContext,
    endpoints: [ReviewedVueCompilerEndpoint; 3],
    response: ContentHash,
}

impl ReviewedVueCompilerExecution {
    /// Returns the exact native executor, bundle and capture generation.
    #[must_use]
    pub const fn context(&self) -> ReviewedVueCompilerContext {
        self.context
    }

    /// Returns the ordered current physical endpoint pins used for execution.
    #[must_use]
    pub const fn endpoints(&self) -> &[ReviewedVueCompilerEndpoint; 3] {
        &self.endpoints
    }

    /// Returns the seal over the exact reviewed stdout.
    #[must_use]
    pub const fn response_hash(&self) -> ContentHash {
        self.response
    }
}

/// Internal compiler stdout carrier used by trusted native and service providers.
///
/// Stock captures contain only their existing transport bytes. The reviewed
/// variant is constructed only by the host after native execution and typed
/// response validation. This carrier has no wire representation.
pub struct TypeScriptProgramCaptureResponse {
    bytes: Vec<u8>,
    reviewed_vue: Option<ReviewedVueCompilerExecution>,
}

impl TypeScriptProgramCaptureResponse {
    /// Wraps an ordinary transport response without granting compiler authority.
    #[must_use]
    pub const fn stock(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            reviewed_vue: None,
        }
    }

    /// Seals exact stdout after the trusted runner has used reviewed Vue arguments.
    ///
    /// Callers must have completed isolated execution, correlated the response
    /// to the request, and validated each witness against the three role pins.
    ///
    /// # Errors
    /// Returns cancellation or a capture scope, endpoint, or size mismatch.
    pub fn reviewed_vue(
        bytes: Vec<u8>,
        context: ReviewedVueCompilerContext,
        endpoints: [ReviewedVueCompilerEndpoint; 3],
        cancellation: &Cancellation,
    ) -> Result<Self, TypeScriptProgramError> {
        cancellation.check()?;
        if bytes.is_empty() || bytes.len() > super::TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES {
            return Err(TypeScriptProgramError::Limit);
        }
        for (index, endpoint) in endpoints.iter().enumerate() {
            cancellation.check()?;
            if endpoint
                .virtual_path
                .strip_prefix("/__rootlight_project__/")
                .is_none_or(str::is_empty)
                || endpoint.source.repository() != context.repository
                || endpoint.source.generation() != context.generation
                || endpoint.source.span().start_byte() != 0
                || endpoint.source.span().end_byte() == 0
                || endpoints[..index].iter().any(|previous| {
                    previous.virtual_path == endpoint.virtual_path
                        || previous.source.span().file() == endpoint.source.span().file()
                        || previous.sha256 == endpoint.sha256
                })
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        let response = content_hash(&bytes);
        cancellation.check()?;
        Ok(Self {
            bytes,
            reviewed_vue: Some(ReviewedVueCompilerExecution {
                context,
                endpoints,
                response,
            }),
        })
    }

    /// Reports whether the runner supplied reviewed execution provenance.
    #[must_use]
    pub const fn has_reviewed_vue(&self) -> bool {
        self.reviewed_vue.is_some()
    }

    /// Returns raw transport bytes for a legacy caller.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Returns transport bytes and execution provenance for current physical sources.
    ///
    /// Stock responses retain their original transport bytes. A reviewed response
    /// binds its three ordered endpoint witnesses to the current snapshots.
    ///
    /// # Errors
    /// Returns cancellation or a changed reviewed scope or physical endpoint.
    pub fn into_checked(
        self,
        expected: ReviewedVueCompilerContext,
        snapshots: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<(Vec<u8>, Option<ReviewedVueCompilerExecution>), TypeScriptProgramError> {
        cancellation.check()?;
        if let Some(review) = &self.reviewed_vue {
            if review.context != expected {
                return Err(TypeScriptProgramError::Identity);
            }
            for endpoint in &review.endpoints {
                check_endpoint(endpoint, snapshots, cancellation)?;
            }
        }
        Ok((self.bytes, self.reviewed_vue))
    }
}

fn check_endpoint(
    endpoint: &ReviewedVueCompilerEndpoint,
    snapshots: &[GenerationBoundSnapshot<'_>],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let path = endpoint
        .virtual_path
        .strip_prefix("/__rootlight_project__/")
        .ok_or(TypeScriptProgramError::Identity)?;
    let mut selected = None;
    for snapshot in snapshots {
        cancellation.check()?;
        if snapshot.path().as_str() == path
            && (selected.replace(snapshot).is_some() || snapshot.source_ref() != &endpoint.source)
        {
            return Err(TypeScriptProgramError::Identity);
        }
    }
    let snapshot = selected.ok_or(TypeScriptProgramError::Identity)?;
    let mut hash = Sha256::new();
    for bytes in snapshot.bytes().chunks(4096) {
        cancellation.check()?;
        hash.update(bytes);
    }
    if hash.finalize() != endpoint.sha256 {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

impl fmt::Debug for TypeScriptProgramCaptureResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TypeScriptProgramCaptureResponse")
            .field("byte_length", &self.bytes.len())
            .field("reviewed_vue", &self.has_reviewed_vue())
            .finish()
    }
}
