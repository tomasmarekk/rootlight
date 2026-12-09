//! Cross-language contract primitives for Rootlight's normalized IR.
//!
//! The frozen version 1.0 envelope remains available for compatibility. Version
//! 1.1 adds language-neutral files, entities, occurrences, relations, provenance,
//! source mappings, coverage, diagnostics, and extension envelopes.
//! Version 1.2 admits stylesheet rule and keyframes entities; producers retain
//! version 1.1 when those kinds are not needed. Version 1.3 adds source markup
//! elements and attributes; 1.4 adds event, error, and modifier declarations.
//! Version 1.5 adds authored document sections and named link definitions.
//! Every supported version decodes explicitly.
//! Untrusted documents and standalone extension envelopes must enter through
//! the explicit byte-bounded decoders. Public dynamic IR values intentionally
//! do not implement `Deserialize`.

#![forbid(unsafe_code)]

mod aggregate_source_recovery;
pub use aggregate_source_recovery::{
    AGGREGATE_SOURCE_ORIGIN_NAMESPACE, AGGREGATE_SOURCE_RECOVERY_DIAGNOSTIC,
    AGGREGATE_SOURCE_RECOVERY_NAMESPACE, AGGREGATE_SOURCE_RECOVERY_REVISION,
    AggregateCapacityResource, AggregateCapacityStage, AggregateSourceRecovery,
    AggregateSourceRecoveryError, decode_aggregate_source_origin_envelope,
    decode_aggregate_source_recovery_envelope, new_aggregate_source_origin_envelope,
    new_aggregate_source_recovery_envelope,
};
mod codeowners_program;
mod dql_query;
mod fsharp_binding;
mod gitignore_program;
mod groovy_binding;
mod groovy_call_lookup;
mod groovy_callable;
mod groovy_member;
mod groovy_type_lookup;
mod identity;
mod lexical;
mod normalized;
mod perl_binding;
mod rdf_statement;
mod rebind;
mod rust_direct_call;
mod source_projection;
mod typescript_compiler_jsx;
mod typescript_compiler_key;
mod typescript_compiler_library_key;
mod typescript_compiler_local_key;
mod typescript_compiler_module;
mod typescript_compiler_property;
mod typescript_computed_key;
mod typescript_module_import;
mod typescript_object_key_expression;
mod typescript_object_spread;
mod typescript_program_capture;
mod typescript_program_lookup;
mod validation;
mod vba_compilation;

pub use codeowners_program::{
    CODEOWNERS_PROGRAM_NAMESPACE, CODEOWNERS_PROGRAM_VERSION, CodeownersInvalidLine,
    CodeownersInvalidReason, CodeownersOwner, CodeownersOwnerKind, CodeownersProgram,
    CodeownersProgramError, CodeownersRule, MAX_CODEOWNERS_ACTIVE_LINES,
    MAX_CODEOWNERS_PROGRAM_PAYLOAD_BYTES, MAX_CODEOWNERS_SOURCE_BYTES,
    decode_codeowners_program_envelope, new_codeowners_program_envelope,
};
pub use dql_query::{
    DQL_QUERY_NAMESPACE, DQL_QUERY_VERSION, DqlBooleanOperator, DqlCallKind, DqlLiteralKind,
    DqlNode, DqlNodeKind, DqlQuery, DqlQueryError, DqlReference, MAX_DQL_QUERY_NODES,
    MAX_DQL_QUERY_PAYLOAD_BYTES, decode_dql_query_envelope, new_dql_query_envelope,
};
pub use fsharp_binding::{
    FSHARP_BINDING_NAMESPACE, FSHARP_BINDING_VERSION, FSHARP_IMPORT_BINDING_VERSION,
    FSHARP_OPENED_BINDING_VERSION, FSHARP_SIGNATURE_ALIAS_BINDING_VERSION,
    FSHARP_SIGNATURE_BINDING_VERSION, FSHARP_SIGNATURE_TYPE_BINDING_VERSION, FSharpBinding,
    FSharpBindingError, FSharpBindingEvidence, MAX_FSHARP_BINDING_COMPONENTS,
    MAX_FSHARP_BINDING_PAYLOAD_BYTES, MAX_FSHARP_PROJECT_MEMBERS, decode_fsharp_binding_envelope,
    new_fsharp_binding_envelope,
};
pub use gitignore_program::{
    GITIGNORE_PROGRAM_NAMESPACE, GITIGNORE_PROGRAM_VERSION, GitignoreAnchoring, GitignorePolarity,
    GitignoreProgram, GitignoreProgramError, GitignoreRule, MAX_GITIGNORE_PROGRAM_PAYLOAD_BYTES,
    MAX_GITIGNORE_RULES, MAX_GITIGNORE_SOURCE_BYTES, decode_gitignore_program_envelope,
    new_gitignore_program_envelope,
};
pub use groovy_binding::{
    GROOVY_BINDING_NAMESPACE, GroovyBindingError, GroovyImportedType,
    decode_groovy_binding_envelope, new_groovy_binding_envelope,
};
pub use groovy_call_lookup::{
    GROOVY_CALL_LOOKUP_NAMESPACE, GROOVY_STATIC_IMPORT_NAMESPACE, GROOVY_VALUE_LOOKUP_NAMESPACE,
    GroovyCallArguments, GroovyCallLookup, GroovyCallLookupError, GroovyStaticImport,
    GroovyValueLookup, GroovyValueWrite, decode_groovy_call_lookup_envelope,
    decode_groovy_call_lookup_envelope_with_encoding, decode_groovy_static_import_envelope,
    decode_groovy_static_import_envelope_with_encoding, decode_groovy_value_lookup_envelope,
    decode_groovy_value_lookup_envelope_with_encoding, new_groovy_call_lookup_envelope,
    new_groovy_call_lookup_envelope_with_encoding, new_groovy_static_import_envelope,
    new_groovy_static_import_envelope_with_encoding, new_groovy_value_lookup_envelope,
    new_groovy_value_lookup_envelope_with_encoding,
};
pub use groovy_callable::{
    GROOVY_CALLABLE_NAMESPACE, GroovyCallable, GroovyCallableDispatch, GroovyCallableError,
    GroovyCallableName, GroovyCallableReturnType, GroovyCallableVisibility,
    decode_groovy_callable_envelope, new_groovy_callable_envelope,
};
pub use groovy_member::{
    GROOVY_MEMBER_NAMESPACE, GroovyMember, GroovyMemberError, GroovyMemberStorage,
    decode_groovy_member_envelope, new_groovy_member_envelope,
};
pub use groovy_type_lookup::{
    GROOVY_TYPE_LOOKUP_NAMESPACE, GroovyTypeLookup, GroovyTypeLookupError,
    decode_groovy_type_lookup_envelope, new_groovy_type_lookup_envelope,
};
pub use identity::{
    FILE_IDENTITY_CLAIM_NAMESPACE, FactIdentityRecipeError, FileIdentityClaim,
    IDENTITY_CLAIM_VERSION, IdentityClaimError, RustImplScopeIdentity, RustScopeIdentityError,
    RustSourceToken, SYMBOL_IDENTITY_CLAIM_NAMESPACE, SYMBOL_IDENTITY_CLAIM_VERSION,
    SymbolIdentityClaim, canonical_rust_impl_scope, canonical_symbol_signature,
    decode_file_identity_claim_envelope, decode_file_identity_claim_envelope_with_checkpoint,
    decode_symbol_identity_claim_envelope, decode_symbol_identity_claim_envelope_with_checkpoint,
    derive_coverage_record_id, derive_coverage_record_id_with_checkpoint,
    derive_diagnostic_record_id, derive_diagnostic_record_id_with_checkpoint,
    derive_occurrence_record_id, derive_occurrence_record_id_with_checkpoint,
    derive_provenance_record_id, derive_provenance_record_id_with_checkpoint,
    derive_relation_record_id, derive_relation_record_id_with_checkpoint,
    derive_rust_impl_scope_identity, derive_skipped_region_id,
    derive_skipped_region_id_with_checkpoint, derive_source_mapping_record_id,
    derive_source_mapping_record_id_with_checkpoint, entity_kind_identity_label,
    new_file_identity_claim_envelope, new_symbol_identity_claim_envelope, rust_source_tokens,
};
#[cfg(feature = "schema")]
pub use lexical::{EncodedLexicalProjectionSchema, LexicalProjectionSchema};
pub use lexical::{
    LEXICAL_ENCODED_PROJECTION_VERSION, LEXICAL_EXTENSION_NAMESPACE, LEXICAL_EXTENSION_VERSION,
    LEXICAL_PROJECTION_VERSION, LEXICAL_SIGNATURE_BATCH_VERSION, LEXICAL_SUMMARY_BATCH_VERSION,
    LexicalEvidence, LexicalEvidenceFormat, LexicalEvidenceKind, LexicalEvidenceV1,
    LexicalExtensionError, MAX_LEXICAL_PAYLOAD_BYTES, MAX_LEXICAL_SIGNATURE_BATCH_ENTRIES,
    MAX_LEXICAL_SIGNATURE_BATCH_PAYLOAD_BYTES, MAX_LEXICAL_SIGNATURE_BYTES,
    MAX_LEXICAL_SUMMARY_BATCH_ENTRIES, MAX_LEXICAL_SUMMARY_BYTES, VerifiedSignatureBatch,
    decode_lexical_evidence, decode_lexical_evidence_envelope,
    decode_lexical_signature_batch_envelope,
    decode_lexical_signature_batch_envelope_with_checkpoint, decode_lexical_summary_batch_envelope,
    encode_lexical_evidence, lexical_signature_batch_decode_workspace_bytes,
    new_lexical_evidence_envelope, new_lexical_signature_batch_envelope,
    new_lexical_summary_batch_envelope, rebind_lexical_evidence_subject,
    validate_lexical_evidence_envelope,
};
pub use normalized::{
    ContainerRef, CoverageRecord, CoverageScope, DiagnosticRecord, DiagnosticSeverity, EntityFlag,
    EntityKind, EntityRecord, EntityVisibility, ExtensionCriticality, ExtensionEnvelope,
    ExtensionEnvelopeDecodeError, FactDomain, FactEvidence, FactRef, FilePathLocator,
    FilePathLocatorEncoding, FilePathLocatorError, FileRecord, IrDocument, IrDocumentDecodeError,
    LegacyIrDocumentDecodeError, MAX_FILE_PATH_LOCATOR_COMPONENTS,
    MAX_FILE_PATH_LOCATOR_ENCODED_BYTES, NORMALIZED_IR_VERSION, NORMALIZED_IR_VERSION_V1_2,
    NORMALIZED_IR_VERSION_V1_3, NORMALIZED_IR_VERSION_V1_4, NORMALIZED_IR_VERSION_V1_5,
    NORMALIZED_IR_VERSION_V1_6, NORMALIZED_IR_VERSION_V1_7, NormalizedIrDocument,
    NormalizedIrVersion, NormalizedRecordDecodeError, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate,
    RelationRecord, SkippedRegion, SkippedRegionReason, SourceMappingKind, SourceMappingRecord,
    decode_diagnostic_record_with_checkpoint, decode_extension_envelope,
    decode_extension_envelope_with_checkpoint, decode_ir_document,
    decode_ir_document_with_checkpoint, decode_legacy_ir_document,
    decode_normalized_ir_document_messagepack_reader_with_checkpoint,
    decode_normalized_ir_document_with_checkpoint, decode_skipped_region_with_checkpoint,
    decode_source_mapping_record_with_checkpoint,
};
pub use perl_binding::{
    MAX_PERL_BINDING_PAYLOAD_BYTES, PERL_BINDING_NAMESPACE, PERL_BINDING_VERSION, PerlBinding,
    PerlBindingError, PerlBindingEvidence, PerlCallableStorage, decode_perl_binding_envelope,
    new_perl_binding_envelope,
};
pub use rdf_statement::{
    DgraphStatementError, MAX_RDF_STATEMENT_PAYLOAD_BYTES, RDF_STATEMENT_NAMESPACE, RdfStatement,
    RdfStatementError, RdfStatementFormat, RdfTerm, RdfTermKind, decode_rdf_statement_envelope,
    new_rdf_statement_envelope,
};
pub use rebind::{
    CanonicalGenerationNeutralDigests, CanonicalNormalizedFileChunk, CanonicalNormalizedIrDocument,
    GenerationNeutralFactIdIndex, NormalizedRebindError, RdfDigestSource,
    canonical_generation_neutral_digests, canonical_generation_neutral_digests_with_rdf,
    generation_neutral_workspace_bytes, rdf_digest_workspace_bytes,
};
pub use rust_direct_call::{
    RUST_DIRECT_CALL_NAMESPACE, RustDirectCall, RustDirectCallError,
    decode_rust_direct_call_envelope, new_rust_direct_call_envelope,
};
pub use source_projection::{
    EncodedSourceTextProjection, MAX_SIGNATURE_SOURCE_PARTS, SignatureSourcePart,
    SourceTextEncoding, SourceTextProjection,
};
pub use typescript_compiler_jsx::{
    MAX_TYPESCRIPT_COMPILER_JSX_BYTES, TYPESCRIPT_COMPILER_JSX_NAMESPACE, TypeScriptCompilerJsx,
    TypeScriptCompilerJsxError, TypeScriptCompilerJsxKind, TypeScriptCompilerJsxProfile,
    decode_typescript_compiler_jsx_envelope, new_typescript_compiler_jsx_envelope,
};
pub use typescript_compiler_key::{
    MAX_TYPESCRIPT_COMPILER_KEY_BYTES, TYPESCRIPT_COMPILER_KEY_NAMESPACE, TypeScriptCompilerKey,
    TypeScriptCompilerKeyError, decode_typescript_compiler_key_envelope,
    new_typescript_compiler_key_envelope,
};
pub use typescript_compiler_library_key::{
    MAX_TYPESCRIPT_COMPILER_LIBRARY_KEY_BYTES, TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE,
    TypeScriptCompilerLibraryKey, TypeScriptCompilerLibraryKeyError,
    TypeScriptCompilerLibraryKeyProfile, TypeScriptCompilerLibrarySpan,
    decode_typescript_compiler_library_key_envelope, new_typescript_compiler_library_key_envelope,
};
pub use typescript_compiler_local_key::{
    MAX_TYPESCRIPT_COMPILER_LOCAL_KEY_BYTES, TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE,
    TypeScriptCompilerLocalKey, TypeScriptCompilerLocalKeyError,
    decode_typescript_compiler_local_key_envelope, new_typescript_compiler_local_key_envelope,
};
pub use typescript_compiler_module::{
    MAX_TYPESCRIPT_COMPILER_MODULE_BYTES, TYPESCRIPT_COMPILER_MODULE_NAMESPACE,
    TypeScriptCompilerModule, TypeScriptCompilerModuleError, TypeScriptCompilerModuleLookup,
    TypeScriptCompilerModuleLookupOutcome, TypeScriptCompilerModuleProfile,
    decode_typescript_compiler_module_envelope, new_typescript_compiler_module_envelope,
    typescript_compiler_module_inventory,
};
pub use typescript_compiler_property::{
    MAX_TYPESCRIPT_COMPILER_PROPERTY_BYTES, MAX_TYPESCRIPT_MEMBER_DECLARATIONS,
    TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE, TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE,
    TypeScriptCompilerProperty, TypeScriptCompilerPropertyDeclaration,
    TypeScriptCompilerPropertyError, TypeScriptCompilerPropertyKind,
    TypeScriptCompilerPropertyProfile, decode_typescript_compiler_property_envelope,
    new_typescript_compiler_property_capture, new_typescript_compiler_property_envelope,
    verify_typescript_compiler_property_capture,
};
pub use typescript_computed_key::{
    MAX_TYPESCRIPT_COMPUTED_KEY_BINDING_BYTES, TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE,
    TypeScriptComputedKeyBinding, TypeScriptComputedKeyBindingError,
    decode_typescript_computed_key_binding_envelope, new_typescript_computed_key_binding_envelope,
};
pub use typescript_module_import::{
    MAX_TYPESCRIPT_MODULE_SPECIFIER_BYTES, TYPESCRIPT_MODULE_IMPORT_NAMESPACE,
    TypeScriptModuleImport, TypeScriptModuleImportError, decode_typescript_module_import_envelope,
    new_typescript_module_import_envelope,
};
pub use typescript_object_key_expression::{
    MAX_TYPESCRIPT_OBJECT_KEY_EXPRESSION_BYTES, TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE,
    TypeScriptObjectKeyExpression, TypeScriptObjectKeyExpressionError, TypeScriptObjectKeyValue,
    decode_typescript_object_key_expression_envelope,
    new_typescript_object_key_expression_envelope,
};
pub use typescript_object_spread::{
    MAX_TYPESCRIPT_OBJECT_SPREAD_BYTES, TYPESCRIPT_OBJECT_SPREAD_NAMESPACE, TypeScriptObjectSpread,
    TypeScriptObjectSpreadError, TypeScriptObjectSpreadProperties,
    decode_typescript_object_spread_envelope, new_typescript_object_spread_envelope,
};
pub use typescript_program_capture::{
    MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES, MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES,
    MAX_TYPESCRIPT_PROGRAM_CAPTURE_PAYLOAD_BYTES, TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE,
    TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureError, TypeScriptProgramCaptureKind,
    decode_typescript_program_capture_envelope, decode_typescript_program_capture_packet,
    decode_typescript_program_capture_packet_from_iter, new_typescript_program_capture_envelope,
};
pub use typescript_program_lookup::{
    MAX_TYPESCRIPT_PROGRAM_EXPANDED_LOOKUP_BYTES, MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS,
    MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS, TypeScriptProgramInternedLookupRow,
    TypeScriptProgramInternedLookups, TypeScriptProgramLookup, TypeScriptProgramLookupEncoding,
    TypeScriptProgramLookupOperation, TypeScriptProgramLookupOrigin,
    TypeScriptProgramLookupOutcome, TypeScriptProgramLookupTraceError,
    deserialize_typescript_program_lookup_array, is_typescript_negative_virtual_lookup_path,
};
pub use validation::{
    ExtensionIdentifier, ExtensionSupport, IrDocumentUsage, IrDocumentUsageError,
    IrDocumentValidationError, IrLimits, UnknownNoncriticalExtensionPolicy,
    canonicalize_ir_document, canonicalize_ir_document_after_fact_rewrite,
    preflight_ir_document_limits, validate_ir_document,
};
pub use vba_compilation::{
    MAX_VBA_COMPILATION_BRANCHES, MAX_VBA_COMPILATION_PAYLOAD_BYTES, VBA_COMPILATION_NAMESPACE,
    VBA_COMPILATION_VERSION, VbaCompilation, VbaCompilationActivity, VbaCompilationBranch,
    VbaCompilationError, decode_vba_compilation_envelope, new_vba_compilation_envelope,
};

use rootlight_ids::{ContentHash, FileId, GenerationId, RepositoryId};
use serde::{Deserialize, Serialize};

/// The initial production IR contract version.
pub const IR_VERSION: IrVersion = IrVersion::new(1, 0);

/// Major/minor version for the normalized IR contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrVersion {
    major: u16,
    minor: u16,
}

impl IrVersion {
    /// Creates an IR version from numeric components.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns the major compatibility component.
    #[must_use]
    pub const fn major(self) -> u16 {
        self.major
    }

    /// Returns the additive minor component.
    #[must_use]
    pub const fn minor(self) -> u16 {
        self.minor
    }

    /// Ensures the version belongs to the supported production major.
    ///
    /// Additive minor versions under major 1 are accepted so newer producers
    /// can emit compatible documents without changing the decoding boundary.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::UnsupportedMajor`] when the major differs
    /// from [`IR_VERSION`].
    pub const fn require_supported(self) -> Result<Self, IrValidationError> {
        if self.major == IR_VERSION.major {
            Ok(self)
        } else {
            Err(IrValidationError::UnsupportedMajor { major: self.major })
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for IrVersion {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "IrVersion".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "properties": {
                "major": { "type": "integer", "const": 1 },
                "minor": { "type": "integer", "minimum": 0, "maximum": 65_535 }
            },
            "required": ["major", "minor"],
            "additionalProperties": false
        })
    }
}

/// A validated half-open source byte span within one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceSpan {
    file: FileId,
    start_byte: u64,
    end_byte: u64,
}

impl SourceSpan {
    /// Creates a half-open span when `start_byte <= end_byte`.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::InvalidSourceSpan`] for an inverted range.
    pub fn new(file: FileId, start_byte: u64, end_byte: u64) -> Result<Self, IrValidationError> {
        if start_byte > end_byte {
            return Err(IrValidationError::InvalidSourceSpan);
        }
        Ok(Self {
            file,
            start_byte,
            end_byte,
        })
    }

    /// Returns the owning file identity.
    #[must_use]
    pub const fn file(self) -> FileId {
        self.file
    }

    /// Returns the inclusive start byte.
    #[must_use]
    pub const fn start_byte(self) -> u64 {
        self.start_byte
    }

    /// Returns the exclusive end byte.
    #[must_use]
    pub const fn end_byte(self) -> u64 {
        self.end_byte
    }
}

impl<'de> Deserialize<'de> for SourceSpan {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireSourceSpan {
            file: FileId,
            start_byte: u64,
            end_byte: u64,
        }

        let wire = WireSourceSpan::deserialize(deserializer)?;
        Self::new(wire.file, wire.start_byte, wire.end_byte).map_err(serde::de::Error::custom)
    }
}

/// A validated one-based inclusive source line range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LineRange {
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    start_line: u64,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    end_line: u64,
}

impl LineRange {
    /// Creates a nonzero inclusive line range.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::InvalidLineRange`] for zero or inverted
    /// line numbers.
    pub fn new(start_line: u64, end_line: u64) -> Result<Self, IrValidationError> {
        if start_line == 0 || start_line > end_line {
            return Err(IrValidationError::InvalidLineRange);
        }
        Ok(Self {
            start_line,
            end_line,
        })
    }

    /// Returns the inclusive first line.
    #[must_use]
    pub const fn start_line(self) -> u64 {
        self.start_line
    }

    /// Returns the inclusive last line.
    #[must_use]
    pub const fn end_line(self) -> u64 {
        self.end_line
    }
}

impl<'de> Deserialize<'de> for LineRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireLineRange {
            start_line: u64,
            end_line: u64,
        }

        let wire = WireLineRange::deserialize(deserializer)?;
        Self::new(wire.start_line, wire.end_line).map_err(serde::de::Error::custom)
    }
}

/// A generation-bound reference to immutable repository source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourceRef {
    repository: RepositoryId,
    generation: GenerationId,
    span: SourceSpan,
    content_hash: ContentHash,
    #[serde(skip_serializing_if = "Option::is_none")]
    line_hint: Option<LineRange>,
}

impl SourceRef {
    /// Creates a generation-bound source reference.
    #[must_use]
    pub const fn new(
        repository: RepositoryId,
        generation: GenerationId,
        span: SourceSpan,
        content_hash: ContentHash,
        line_hint: Option<LineRange>,
    ) -> Self {
        Self {
            repository,
            generation,
            span,
            content_hash,
            line_hint,
        }
    }

    /// Returns the repository identity.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the pinned generation identity.
    #[must_use]
    pub const fn generation(&self) -> GenerationId {
        self.generation
    }

    /// Returns the authoritative byte span.
    #[must_use]
    pub const fn span(&self) -> SourceSpan {
        self.span
    }

    /// Returns the expected immutable content hash.
    #[must_use]
    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the optional presentation-only line hint.
    #[must_use]
    pub const fn line_hint(&self) -> Option<LineRange> {
        self.line_hint
    }
}

/// Evidence class supporting a normalized fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceKind {
    /// Direct syntax declaration or occurrence.
    Syntax,
    /// Compiler or precise index evidence.
    Compiler,
    /// Language-server evidence.
    LanguageServer,
    /// Imported SCIP evidence.
    Scip,
    /// Bounded deterministic derivation from base facts.
    Derived,
}

/// Declared language-analysis tier for one producer or result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AnalysisTier {
    /// Compiler-assisted project semantics.
    TierA,
    /// Full structural semantics.
    TierB,
    /// Symbols and imports.
    TierC,
    /// Syntax fallback.
    TierD,
}

/// Fixed-point confidence from 0 through 1000 inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Confidence(#[cfg_attr(feature = "schema", schemars(range(max = 1_000)))] u16);

impl Confidence {
    /// Creates a checked fixed-point confidence.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::InvalidConfidence`] above 1000.
    pub const fn new(value: u16) -> Result<Self, IrValidationError> {
        if value <= 1_000 {
            Ok(Self(value))
        } else {
            Err(IrValidationError::InvalidConfidence)
        }
    }

    /// Returns the fixed-point value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = u16::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Completeness of a bounded fact or result set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CoverageStatus {
    /// The declared domain was completely analyzed.
    Complete,
    /// A documented bound truncated the domain.
    Bounded,
    /// A representative sample was analyzed.
    Sampled,
    /// Completeness could not be established.
    Unknown,
}

/// Stable identity of the component that produced facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProducerIdentity {
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9_.+-]+$"))
    )]
    name: String,
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9_.+-]+$"))
    )]
    version: String,
    configuration_hash: ContentHash,
}

impl ProducerIdentity {
    /// Creates a producer identity from validated source-free labels.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::InvalidProducerLabel`] for empty, oversized,
    /// whitespace-containing, or path-shaped labels.
    pub fn new(
        name: &str,
        version: &str,
        configuration_hash: ContentHash,
    ) -> Result<Self, IrValidationError> {
        if !valid_label(name) || !valid_label(version) {
            return Err(IrValidationError::InvalidProducerLabel);
        }
        Ok(Self {
            name: name.to_owned(),
            version: version.to_owned(),
            configuration_hash,
        })
    }

    /// Returns the producer name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the producer version label.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the producer configuration hash.
    #[must_use]
    pub const fn configuration_hash(&self) -> ContentHash {
        self.configuration_hash
    }
}

/// Stable digest identifying one build-context interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BuildContextIdentity {
    digest: ContentHash,
}

impl BuildContextIdentity {
    /// Creates a build-context identity from its canonical digest.
    #[must_use]
    pub const fn new(digest: ContentHash) -> Self {
        Self { digest }
    }

    /// Returns the canonical build-context digest.
    #[must_use]
    pub const fn digest(self) -> ContentHash {
        self.digest
    }
}

/// Versioned P0 envelope for normalized IR contract fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IrDocumentSchema {
    /// IR contract version used by the document.
    version: IrVersion,
    /// Immutable repository generation owning every source reference.
    generation: GenerationId,
    /// Producer identity for the contained facts.
    producer: ProducerIdentity,
    /// Build context used to interpret conditional source.
    build_context: BuildContextIdentity,
    /// Declared completeness of the document.
    coverage: CoverageStatus,
    /// Evidence class supporting the document.
    evidence: EvidenceKind,
}

impl IrDocumentSchema {
    /// Creates a checked normalized-IR contract envelope.
    ///
    /// # Errors
    ///
    /// Returns [`IrValidationError::UnsupportedMajor`] when `version` is not in
    /// the supported production major.
    pub fn new(
        version: IrVersion,
        generation: GenerationId,
        producer: ProducerIdentity,
        build_context: BuildContextIdentity,
        coverage: CoverageStatus,
        evidence: EvidenceKind,
    ) -> Result<Self, IrValidationError> {
        let version = version.require_supported()?;
        Ok(Self {
            version,
            generation,
            producer,
            build_context,
            coverage,
            evidence,
        })
    }

    /// Returns the compatible IR contract version.
    #[must_use]
    pub const fn version(&self) -> IrVersion {
        self.version
    }

    /// Returns the immutable repository generation.
    #[must_use]
    pub const fn generation(&self) -> GenerationId {
        self.generation
    }

    /// Returns the producer identity.
    #[must_use]
    pub const fn producer(&self) -> &ProducerIdentity {
        &self.producer
    }

    /// Returns the build-context identity.
    #[must_use]
    pub const fn build_context(&self) -> BuildContextIdentity {
        self.build_context
    }

    /// Returns the declared coverage status.
    #[must_use]
    pub const fn coverage(&self) -> CoverageStatus {
        self.coverage
    }

    /// Returns the evidence class.
    #[must_use]
    pub const fn evidence(&self) -> EvidenceKind {
        self.evidence
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

/// Validation failures for normalized IR primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IrValidationError {
    /// The document uses an unsupported IR major version.
    #[error("unsupported IR major version {major}")]
    UnsupportedMajor {
        /// Unsupported major component.
        major: u16,
    },
    /// A byte span was inverted.
    #[error("source span start exceeds end")]
    InvalidSourceSpan,
    /// A line range was zero or inverted.
    #[error("source line range is invalid")]
    InvalidLineRange,
    /// Confidence exceeded its fixed-point range.
    #[error("confidence exceeds 1000")]
    InvalidConfidence,
    /// A producer label was unsafe or unbounded.
    #[error("producer label is invalid")]
    InvalidProducerLabel,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, content_hash, derive_repository};

    #[test]
    fn validates_source_ranges() {
        let file = FileId::from_bytes([1; 20]);
        assert!(SourceSpan::new(file, 10, 9).is_err());
        assert!(LineRange::new(0, 1).is_err());
        assert!(LineRange::new(2, 1).is_err());
    }

    #[test]
    fn confidence_is_bounded() {
        assert_eq!(Confidence::new(1_000).map(Confidence::get), Ok(1_000));
        assert_eq!(
            Confidence::new(1_001),
            Err(IrValidationError::InvalidConfidence)
        );
    }

    #[test]
    fn source_reference_is_generation_bound() {
        let repository = derive_repository(b"repository").id();
        let generation = GenerationId::from_bytes([2; 20]);
        let span =
            SourceSpan::new(FileId::from_bytes([3; 20]), 0, 12).expect("fixture span is valid");
        let reference =
            SourceRef::new(repository, generation, span, content_hash(b"fixture"), None);
        assert_eq!(reference.repository(), repository);
        assert_eq!(reference.generation(), generation);
    }

    #[test]
    fn source_reference_line_hint_wire_shape_tracks_availability() {
        let repository = derive_repository(b"repository").id();
        let generation = GenerationId::from_bytes([2; 20]);
        let span =
            SourceSpan::new(FileId::from_bytes([3; 20]), 0, 12).expect("fixture span is valid");
        let hash = content_hash(b"fixture");
        let without_hint = SourceRef::new(repository, generation, span, hash, None);

        let serialized = serde_json::to_value(&without_hint).expect("source reference serializes");
        assert!(serialized.get("line_hint").is_none());

        let mut legacy_null = serialized.clone();
        legacy_null["line_hint"] = serde_json::Value::Null;
        assert_eq!(
            serde_json::from_value::<SourceRef>(legacy_null)
                .expect("legacy explicit null remains readable"),
            without_hint
        );

        let line_hint = LineRange::new(2, 3).expect("fixture lines are valid");
        let with_hint = SourceRef::new(repository, generation, span, hash, Some(line_hint));
        assert_eq!(
            serde_json::to_value(with_hint).expect("source reference serializes")["line_hint"],
            serde_json::json!({"start_line": 2, "end_line": 3})
        );
    }

    #[test]
    fn deserialization_preserves_primitive_invariants() {
        let file = FileId::from_bytes([3; 20]).to_string();
        assert!(
            serde_json::from_value::<SourceSpan>(serde_json::json!({
                "file": file,
                "start_byte": 12,
                "end_byte": 11
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<LineRange>(serde_json::json!({
                "start_line": 0,
                "end_line": 1
            }))
            .is_err()
        );
        assert!(serde_json::from_value::<Confidence>(serde_json::json!(1_001)).is_err());
        assert!(
            ProducerIdentity::new("path/shaped", "1.0", content_hash(b"configuration")).is_err()
        );
    }

    #[test]
    fn nested_source_reference_deserialization_is_checked() {
        let repository = derive_repository(b"repository").id();
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let invalid = serde_json::json!({
            "repository": repository,
            "generation": generation,
            "span": {"file": file, "start_byte": 8, "end_byte": 7},
            "content_hash": content_hash(b"fixture"),
            "line_hint": {"start_line": 0, "end_line": 1}
        });

        assert!(serde_json::from_value::<SourceRef>(invalid).is_err());
    }

    #[cfg(feature = "schema")]
    #[test]
    fn document_accepts_additive_minors_and_rejects_other_majors() {
        let generation = GenerationId::from_bytes([2; 20]);
        let hash = content_hash(b"fixture");
        let document = |major, minor| {
            serde_json::json!({
                "version": {"major": major, "minor": minor},
                "generation": generation,
                "producer": {
                    "name": "fixture",
                    "version": "1.0",
                    "configuration_hash": hash
                },
                "build_context": {"digest": hash},
                "coverage": "complete",
                "evidence": "syntax"
            })
        };

        let encoded =
            serde_json::to_vec(&document(1, u16::MAX)).expect("legacy fixture serializes");
        let decoded = decode_legacy_ir_document(&encoded, &IrLimits::default())
            .expect("additive minor is supported");
        assert_eq!(decoded.version(), IrVersion::new(1, u16::MAX));
        for major in [0, 2] {
            let encoded =
                serde_json::to_vec(&document(major, 0)).expect("legacy fixture serializes");
            assert!(decode_legacy_ir_document(&encoded, &IrLimits::default()).is_err());
        }
    }
}
