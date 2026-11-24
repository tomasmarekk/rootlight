//! Bounded capture packets for an isolated TypeScript compiler program.
//! Validation correlates observations with immutable inputs. It establishes no
//! effective-build authority, semantic completeness, or permission to remove gaps.

mod captured_response;
mod validation;
mod wire;

#[cfg(test)]
mod tests;

use rootlight_cancel::{Cancellation, Cancelled};

pub use captured_response::*;
pub use wire::*;

/// Current request contract understood by the fixed compiler driver.
pub const TYPESCRIPT_PROGRAM_REQUEST_SCHEMA: &str = "rootlight.typescript_program_request/1";
/// Current successful compiler-capture contract.
pub const TYPESCRIPT_PROGRAM_RESULT_SCHEMA: &str = "rootlight.typescript_program_result/1";
/// Current bounded compiler-driver failure contract.
pub const TYPESCRIPT_PROGRAM_FAILURE_SCHEMA: &str = "rootlight.typescript_program_failure/1";
/// Supported compiler identity for this capture protocol.
pub const TYPESCRIPT_PROGRAM_COMPILER_VERSION: &str = "4.9.5";
/// Maximum serialized immutable-input packet.
pub const TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum serialized capture output, independent of the requested smaller limit.
pub const TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// A malformed, uncorrelated, or unbounded compiler-capture packet.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TypeScriptProgramError {
    /// Input or output exceeded a fixed or requested capture bound.
    #[error("typescript program capture limit exceeded")]
    Limit,
    /// The packet does not use the exact supported schema or scope.
    #[error("unsupported typescript program capture schema")]
    Schema,
    /// A request, compiler, profile, source, or lookup identity did not correlate.
    #[error("typescript program capture identity mismatch")]
    Identity,
    /// A path escaped or contradicted its declared virtual source role.
    #[error("invalid typescript program capture path")]
    Path,
    /// An import source interval or decoded module value did not match the input.
    #[error("invalid typescript program import source")]
    Source,
    /// Lookup outcomes or their program/import intervals contradicted captured input.
    #[error("invalid typescript program lookup capture")]
    Lookup,
    /// The JSON packet could not be decoded or encoded.
    #[error("invalid typescript program capture json")]
    Json(#[source] serde_json::Error),
    /// Strict source-literal decoding failed.
    #[error("invalid typescript program module literal")]
    Literal(#[source] rootlight_adapter_sdk::AdapterError),
    /// Cooperative cancellation interrupted validation.
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

impl TypeScriptProgramRequest {
    /// Checks bounded wire structure and immutable-input identities.
    ///
    /// Hash strings identify the caller's captured physical bytes; `text` may be
    /// decoded UTF-8, so this function deliberately does not rehash it as raw source.
    /// Construction and validation do not establish selected-program authority.
    ///
    /// # Errors
    /// Returns a typed bounds, schema, identity, path, or cancellation failure.
    pub fn validate(&self, cancellation: &Cancellation) -> Result<(), TypeScriptProgramError> {
        validation::request(self, cancellation)
    }

    /// Checks an intentionally source-empty provider template before capture.
    ///
    /// Every ordinary guard applies except config-to-source membership. A
    /// template is not an executable request; the service must add actual sources
    /// and use ordinary validation before dispatch.
    ///
    /// # Errors
    /// Returns a typed validation failure, including when sources are nonempty.
    pub fn validate_template(
        &self,
        cancellation: &Cancellation,
    ) -> Result<(), TypeScriptProgramError> {
        validation::template(self, cancellation)
    }

    /// Encodes one validated packet without growing beyond the hard input ceiling.
    ///
    /// # Errors
    /// Returns validation, bounded-allocation, serialization, or cancellation errors.
    pub fn encode(&self, cancellation: &Cancellation) -> Result<Vec<u8>, TypeScriptProgramError> {
        self.validate(cancellation)?;
        validation::encode(self)
    }

    /// Encodes a validated source-empty template under the ordinary packet bound.
    ///
    /// This encoding can identify provider configuration but cannot be dispatched
    /// as a program request until captured sources satisfy ordinary validation.
    ///
    /// # Errors
    /// Returns template validation, serialization, allocation, or size failures.
    pub fn encode_template(
        &self,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, TypeScriptProgramError> {
        self.validate_template(cancellation)?;
        validation::encode(self)
    }

    /// Returns the exact authenticated compiler/tool-bundle fingerprint to correlate.
    #[must_use]
    pub fn bundle_digest(&self) -> &str {
        &self.compiler.bundle_digest
    }

    /// Returns the requested output ceiling after clamping to the host hard bound.
    #[must_use]
    pub fn output_limit(&self) -> usize {
        self.limits
            .max_output_bytes
            .min(TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES)
    }
}

/// Decodes a successful capture and checks every source/profile/lookup correlation.
///
/// A successful return describes compiler-program observations only. Unknown host
/// reads and diagnostics remain visible; it is not a resolver context certificate.
///
/// # Errors
/// Returns a typed packet, correlation, source, lookup, limit, or cancellation error.
pub fn decode_typescript_program_result(
    request: &TypeScriptProgramRequest,
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<TypeScriptProgramResult, TypeScriptProgramError> {
    request.validate(cancellation)?;
    validation::packet(bytes, request.output_limit())?;
    let result = match request.lookup_encoding {
        None => serde_json::from_slice(bytes).map_err(TypeScriptProgramError::Json)?,
        Some(TypeScriptProgramLookupEncoding::Interned) => {
            validation::decode_interned(request, bytes, cancellation)?
        }
    };
    validation::result(request, &result, cancellation)?;
    Ok(result)
}

/// Decodes a bounded, correlated failure without treating child text as host errors.
///
/// # Errors
/// Returns a typed schema, identity, JSON, size, or cancellation failure.
pub fn decode_typescript_program_failure(
    request: &TypeScriptProgramRequest,
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<TypeScriptProgramFailure, TypeScriptProgramError> {
    request.validate(cancellation)?;
    validation::packet(bytes, request.output_limit().min(16 * 1024))?;
    let failure: TypeScriptProgramFailure =
        serde_json::from_slice(bytes).map_err(TypeScriptProgramError::Json)?;
    if failure.schema != TYPESCRIPT_PROGRAM_FAILURE_SCHEMA {
        return Err(TypeScriptProgramError::Schema);
    }
    if failure.request_id != request.request_id {
        return Err(TypeScriptProgramError::Identity);
    }
    if failure.message.len() > 8192 || failure.message.contains('\0') {
        return Err(TypeScriptProgramError::Limit);
    }
    cancellation.check()?;
    Ok(failure)
}
