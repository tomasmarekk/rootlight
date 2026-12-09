//! Generation-neutral normalized chunks and bounded generation rebinding.
//!
//! Canonical chunks are process-local reuse artifacts. They never change the
//! durable IR format and accept only extension namespaces with identity recipes
//! that this module can completely reconstruct.

#[cfg(test)]
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use rootlight_ids::{ContentHash, FactId, FileId, GenerationId, SymbolId};
use serde::Serialize;

use crate::lexical::{
    LexicalExtensionError, VerifiedSignatureBatch, rebind_lexical_evidence_subject,
};
use crate::validation::{canonicalize_ir_document_ref, validate_canonical_ir_document};
use crate::{
    CODEOWNERS_PROGRAM_NAMESPACE, decode_codeowners_program_envelope,
    new_codeowners_program_envelope,
};
use crate::{
    CoverageRecord, DiagnosticRecord, ExtensionEnvelope, ExtensionSupport,
    FILE_IDENTITY_CLAIM_NAMESPACE, FactEvidence, FactRef, FileRecord, IrDocumentValidationError,
    IrLimits, LEXICAL_EXTENSION_NAMESPACE, LEXICAL_SUMMARY_BATCH_VERSION, NormalizedIrDocument,
    OccurrenceRecord, ProvenanceRecord, RelationEndpoint, RelationRecord,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SourceMappingRecord, SourceRef,
    UnknownNoncriticalExtensionPolicy, canonicalize_ir_document,
    decode_file_identity_claim_envelope, decode_lexical_evidence_envelope,
    decode_lexical_summary_batch_envelope, decode_symbol_identity_claim_envelope_with_checkpoint,
    derive_coverage_record_id, derive_diagnostic_record_id, derive_occurrence_record_id,
    derive_provenance_record_id, derive_relation_record_id, derive_skipped_region_id,
    derive_source_mapping_record_id, new_file_identity_claim_envelope,
    new_lexical_evidence_envelope, new_lexical_summary_batch_envelope,
    new_symbol_identity_claim_envelope,
};
use crate::{DQL_QUERY_NAMESPACE, decode_dql_query_envelope, new_dql_query_envelope};
use crate::{
    FSHARP_BINDING_NAMESPACE, decode_fsharp_binding_envelope, new_fsharp_binding_envelope,
};
use crate::{
    GITIGNORE_PROGRAM_NAMESPACE, decode_gitignore_program_envelope, new_gitignore_program_envelope,
};
use crate::{
    GROOVY_BINDING_NAMESPACE, decode_groovy_binding_envelope, new_groovy_binding_envelope,
};
use crate::{
    GROOVY_CALL_LOOKUP_NAMESPACE, GROOVY_STATIC_IMPORT_NAMESPACE,
    decode_groovy_call_lookup_envelope_with_encoding,
    decode_groovy_static_import_envelope_with_encoding,
    new_groovy_call_lookup_envelope_with_encoding, new_groovy_static_import_envelope_with_encoding,
};
use crate::{
    GROOVY_CALLABLE_NAMESPACE, decode_groovy_callable_envelope, new_groovy_callable_envelope,
};
use crate::{GROOVY_MEMBER_NAMESPACE, decode_groovy_member_envelope, new_groovy_member_envelope};
use crate::{
    GROOVY_TYPE_LOOKUP_NAMESPACE, decode_groovy_type_lookup_envelope,
    new_groovy_type_lookup_envelope,
};
use crate::{
    GROOVY_VALUE_LOOKUP_NAMESPACE, decode_groovy_value_lookup_envelope_with_encoding,
    new_groovy_value_lookup_envelope_with_encoding,
};
use crate::{PERL_BINDING_NAMESPACE, decode_perl_binding_envelope, new_perl_binding_envelope};
use crate::{RDF_STATEMENT_NAMESPACE, decode_rdf_statement_envelope, new_rdf_statement_envelope};
use crate::{
    RUST_DIRECT_CALL_NAMESPACE, decode_rust_direct_call_envelope, new_rust_direct_call_envelope,
};
use crate::{
    VBA_COMPILATION_NAMESPACE, decode_vba_compilation_envelope, new_vba_compilation_envelope,
};
#[cfg(test)]
use crate::{
    decode_groovy_call_lookup_envelope, decode_groovy_static_import_envelope,
    decode_groovy_value_lookup_envelope, new_groovy_call_lookup_envelope,
    new_groovy_static_import_envelope, new_groovy_value_lookup_envelope,
};

const GENERATION_NEUTRAL_ID: GenerationId = GenerationId::from_bytes([0; 20]);
const CHUNK_DIGEST_DOMAIN: &str = "rootlight.normalized-file-chunk/v1";

/// A canonical generation-neutral normalized chunk for one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalNormalizedFileChunk {
    document: NormalizedIrDocument,
    file: FileId,
    digest: ContentHash,
    encoded_bytes: usize,
}

mod rdf_digest;
pub use rdf_digest::{
    RdfDigestSource, canonical_generation_neutral_digests_with_rdf, rdf_digest_workspace_bytes,
};

/// A complete canonical IR document with generation-owned identity neutralized.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalGenerationNeutralDocument {
    document: NormalizedIrDocument,
    fact_id_map: FactIdMap,
}

/// Owned canonical IR carrying the validation proof required by fast projection.
#[derive(Debug)]
pub struct CanonicalNormalizedIrDocument {
    document: NormalizedIrDocument,
    last_verified_signature_batch: AtomicUsize,
}

impl Clone for CanonicalNormalizedIrDocument {
    fn clone(&self) -> Self {
        Self {
            document: self.document.clone(),
            last_verified_signature_batch: AtomicUsize::new(usize::MAX),
        }
    }
}

impl PartialEq for CanonicalNormalizedIrDocument {
    fn eq(&self, other: &Self) -> bool {
        self.document == other.document
    }
}

impl Eq for CanonicalNormalizedIrDocument {}

impl CanonicalNormalizedIrDocument {
    /// Validates and canonicalizes one normalized document.
    ///
    /// # Errors
    ///
    /// Returns [`IrDocumentValidationError`] for the same contract, quota,
    /// ownership, reference, and extension failures as
    /// [`canonicalize_ir_document`].
    pub fn new(
        document: NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
    ) -> Result<Self, IrDocumentValidationError> {
        Ok(Self {
            document: canonicalize_ir_document(document, limits, extensions)?,
            last_verified_signature_batch: AtomicUsize::new(usize::MAX),
        })
    }

    /// Returns the canonical validated document.
    #[must_use]
    pub const fn document(&self) -> &NormalizedIrDocument {
        &self.document
    }

    /// Reads the members of a signature batch from this immutable document.
    ///
    /// # Errors
    /// Rejects missing or invalid envelopes and interrupted reads.
    pub fn read_signature_batch(
        &self,
        ordinal: usize,
        checkpoint: impl FnMut() -> bool,
    ) -> Result<(VerifiedSignatureBatch<'_>, Vec<(SymbolId, ContentHash)>), LexicalExtensionError>
    {
        let envelope = self
            .document
            .extensions
            .get(ordinal)
            .ok_or(LexicalExtensionError::MalformedPayload)?;
        // An ordinal identifies immutable bytes only within this document. A
        // concurrent replacement of the hint can only require another validation.
        if self.last_verified_signature_batch.load(Ordering::Relaxed) == ordinal {
            return VerifiedSignatureBatch::read_prevalidated(envelope, checkpoint);
        }
        let result = VerifiedSignatureBatch::read(envelope, checkpoint)?;
        self.last_verified_signature_batch
            .store(ordinal, Ordering::Relaxed);
        Ok(result)
    }

    /// Consumes the proof wrapper into its canonical document.
    #[must_use]
    pub fn into_document(self) -> NormalizedIrDocument {
        self.document
    }

    /// Streams generation-neutral digests without repeating validation.
    ///
    /// # Errors
    ///
    /// Returns [`NormalizedRebindError`] for unsupported identity recipes,
    /// resource exhaustion, or caller interruption.
    pub fn generation_neutral_digests(
        &self,
        checkpoint: impl FnMut() -> bool,
    ) -> Result<CanonicalGenerationNeutralDigests, NormalizedRebindError> {
        canonical_generation_neutral_digests_for_prevalidated_document(&self.document, checkpoint)
    }
}

/// Bounded lookup of complete generation-neutral identities for normalized facts.
///
/// The index uses the same identity recipes as canonical chunk rebinding, while
/// accepting noncanonical producer order without modifying the source document.
/// Equal neutral identities are possible for distinct source identities; they do
/// not establish a contradiction or a one-to-one identity correspondence.
#[derive(Debug)]
pub struct GenerationNeutralFactIdIndex {
    ids: FactIdMap,
}

impl GenerationNeutralFactIdIndex {
    /// Validates a document and reconstructs every supported fact identity once.
    ///
    /// Typed producer collection, nested-item, and string quotas are checked
    /// before the single canonical document clone. The encoded-document byte
    /// quota belongs to wire decoding, not this typed-input API. Validation
    /// and canonicalization are bounded atomic operations bracketed by caller
    /// checkpoints; graph reconstruction checks throughout its traversal. Peak
    /// workspace includes the canonical clone, compact fact/dependency buffers,
    /// and one rebound record. All source extensions are preserved for identity
    /// reconstruction, independently of noncritical display policy.
    ///
    /// # Errors
    ///
    /// Returns [`NormalizedRebindError`] for invalid or oversized documents,
    /// unsupported extension recipes, missing or cyclic dependencies, checked
    /// allocation/accounting failures, or a caller checkpoint returning `false`.
    pub fn new(
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<Self, NormalizedRebindError> {
        ensure_projection_continues(&mut checkpoint)?;
        let mut preservation = extensions.clone();
        preservation.unknown_noncritical = UnknownNoncriticalExtensionPolicy::Preserve;
        let canonical = canonicalize_ir_document_ref(document, limits, &preservation)?;
        ensure_projection_continues(&mut checkpoint)?;
        require_supported_extensions_with_checkpoint(&canonical, &mut checkpoint)?;
        let ids = derive_fact_id_map(&canonical, GENERATION_NEUTRAL_ID, &mut checkpoint)?;
        ensure_projection_continues(&mut checkpoint)?;
        Ok(Self { ids })
    }

    /// Returns the reconstructed neutral identity, or `None` for an absent fact.
    #[must_use]
    pub fn get(&self, original: FactId) -> Option<FactId> {
        self.ids.get(original)
    }

    /// Reconstructs one RDF v1 neutral identity using this complete base ID map.
    ///
    /// The returned scalar is digest data, not a graph or publication capability.
    ///
    /// # Errors
    /// Rejects unsupported or oversized RDF, unknown global provenance, invalid
    /// identity recipes and caller interruption.
    pub fn rdf_statement_id(
        &self,
        record: &ExtensionEnvelope,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<FactId, NormalizedRebindError> {
        ensure_projection_continues(&mut checkpoint)?;
        if record.namespace != RDF_STATEMENT_NAMESPACE || record.version != "1" {
            return Err(NormalizedRebindError::UnsupportedExtension);
        }
        crate::IrDocumentUsage::measure_extension(record, &IrLimits::default())
            .map_err(|_| NormalizedRebindError::ResourceLimit)?;
        let repository = record.repository;
        let rebound = rebind_extension(
            record.clone(),
            repository,
            GENERATION_NEUTRAL_ID,
            &self.ids,
            &mut checkpoint,
        )?;
        ensure_projection_continues(&mut checkpoint)?;
        Ok(rebound.id)
    }
}

/// Compact digests of a complete generation-neutral canonical IR projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalGenerationNeutralDigests {
    complete: ContentHash,
    coverage: ContentHash,
    provenance: ContentHash,
    stable_identities: ContentHash,
    records: u64,
    coverage_records: u64,
    provenance_records: u64,
    stable_identities_records: u64,
}

impl CanonicalGenerationNeutralDigests {
    /// Returns the digest binding every normalized record and document header.
    #[must_use]
    pub const fn complete(self) -> ContentHash {
        self.complete
    }

    /// Returns the digest binding coverage, skipped-region, and diagnostic records.
    #[must_use]
    pub const fn coverage(self) -> ContentHash {
        self.coverage
    }

    /// Returns the digest binding every provenance record.
    #[must_use]
    pub const fn provenance(self) -> ContentHash {
        self.provenance
    }

    /// Returns the digest binding stable and reconstructed fact identities.
    #[must_use]
    pub const fn stable_identities(self) -> ContentHash {
        self.stable_identities
    }

    /// Returns the number of records bound by the complete digest.
    #[must_use]
    pub const fn records(self) -> u64 {
        self.records
    }

    /// Returns the number of coverage-domain records.
    #[must_use]
    pub const fn coverage_records(self) -> u64 {
        self.coverage_records
    }

    /// Returns the number of provenance records.
    #[must_use]
    pub const fn provenance_records(self) -> u64 {
        self.provenance_records
    }

    /// Returns the number of stable identities.
    #[must_use]
    pub const fn stable_identities_records(self) -> u64 {
        self.stable_identities_records
    }
}

impl CanonicalGenerationNeutralDocument {
    /// Canonicalizes and rebinds a complete document to the neutral generation.
    ///
    /// Repository-, file-, and symbol-scoped identities remain unchanged.
    /// Generation-dependent fact identities and every reference to them are
    /// reconstructed through the same path used by incremental chunk reuse.
    ///
    /// # Errors
    ///
    /// Returns [`NormalizedRebindError`] when the input violates IR limits,
    /// contains an unsupported extension, has an incomplete or cyclic fact
    /// graph, or cannot reconstruct every typed identity.
    #[cfg(test)]
    fn new(
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
    ) -> Result<Self, NormalizedRebindError> {
        Self::new_with_checkpoint(document, limits, extensions, || true)
    }

    fn new_with_checkpoint(
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<Self, NormalizedRebindError> {
        ensure_projection_continues(&mut checkpoint)?;
        require_supported_extensions_with_checkpoint(document, &mut checkpoint)?;
        let canonical = canonical_preserving_extensions(document.clone(), limits, extensions)?;
        ensure_projection_continues(&mut checkpoint)?;
        let (document, fact_id_map) = rebind_document_with_map_with_checkpoint(
            canonical,
            GENERATION_NEUTRAL_ID,
            limits,
            extensions,
            checkpoint,
        )?;
        Ok(Self {
            document,
            fact_id_map,
        })
    }

    /// Returns the reconstructed identity for one source-generation fact.
    #[must_use]
    #[cfg(test)]
    fn rebind_fact_id(&self, fact: FactId) -> Option<FactId> {
        self.fact_id_map.get(fact)
    }
}

/// Streams compact generation-neutral digests for one complete canonical document.
///
/// The implementation retains bounded compact graph workspace proportional to
/// the document's facts and dependency edges, plus one rebound record at a
/// time. `checkpoint` is called throughout graph traversal and record hashing
/// so callers can preserve their cancellation contract without adding a
/// transport dependency to this crate.
///
/// Identity ordering uses in-place sorts over that pre-admitted workspace.
/// Each sort is one atomic bounded operation, with cancellation checkpoints
/// immediately before and after it.
///
/// # Errors
///
/// Returns [`NormalizedRebindError`] when the document is invalid, contains an
/// unsupported extension, cannot reconstruct every identity, exceeds checked
/// record accounting, or the caller checkpoint returns `false`.
pub fn canonical_generation_neutral_digests(
    document: &NormalizedIrDocument,
    limits: &IrLimits,
    extensions: &ExtensionSupport,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<CanonicalGenerationNeutralDigests, NormalizedRebindError> {
    validate_canonical_ir_document(document, limits, extensions)?;
    canonical_generation_neutral_digests_for_prevalidated_document(document, &mut checkpoint)
}

/// Streams neutral digests for a document already proven canonical and valid.
///
/// This is the publication entry point for a caller retaining an external
/// identity-verification proof. It deliberately avoids repeating the
/// allocation-heavy general IR validator.
///
/// # Errors
///
/// Returns [`NormalizedRebindError`] when unsupported extensions or identity
/// reconstruction prevent a complete projection, resource accounting fails,
/// or the caller checkpoint returns `false`.
fn canonical_generation_neutral_digests_for_prevalidated_document(
    document: &NormalizedIrDocument,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<CanonicalGenerationNeutralDigests, NormalizedRebindError> {
    digest_with_rdf(
        document,
        &mut rdf_digest::EmptyRdfSource,
        0,
        &IrLimits::default(),
        &mut checkpoint,
    )
}

fn digest_with_rdf(
    document: &NormalizedIrDocument,
    source: &mut impl RdfDigestSource,
    count: usize,
    limits: &IrLimits,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<CanonicalGenerationNeutralDigests, NormalizedRebindError> {
    require_supported_extensions_with_checkpoint(document, checkpoint)?;
    let ids = derive_fact_id_map(document, GENERATION_NEUTRAL_ID, &mut *checkpoint)?;
    let external = rdf_digest::collect(document, &ids, source, count, limits, checkpoint)?;
    let mut hashers = LogicalProjectionHashers::new();
    hashers
        .complete
        .record(&(document.version, document.repository, GENERATION_NEUTRAL_ID))?;
    hashers.stable.record(&document.repository)?;

    hashers.complete.category(1, document.files.len())?;
    hashers.stable.category(1, document.files.len())?;
    for record in &document.files {
        ensure_projection_continues(checkpoint)?;
        let record = rebind_file(record.clone(), GENERATION_NEUTRAL_ID, &ids, checkpoint)?;
        hashers.complete.record(&record)?;
        ensure_projection_continues(checkpoint)?;
        hashers.stable.record(&record.id)?;
    }
    hashers.complete.category(2, document.entities.len())?;
    hashers.stable.category(2, document.entities.len())?;
    for record in &document.entities {
        ensure_projection_continues(checkpoint)?;
        let record = rebind_entity(record.clone(), GENERATION_NEUTRAL_ID, &ids, checkpoint)?;
        hashers.complete.record(&record)?;
        ensure_projection_continues(checkpoint)?;
        hashers.stable.record(&record.id)?;
    }

    type FactCategory = (u8, usize, fn(usize) -> FactLocation);
    let fact_categories: [FactCategory; 8] = [
        (3, document.occurrences.len(), FactLocation::Occurrence),
        (4, document.relations.len(), FactLocation::Relation),
        (5, document.provenance.len(), FactLocation::Provenance),
        (
            6,
            document.source_mappings.len(),
            FactLocation::SourceMapping,
        ),
        (7, document.coverage_records.len(), FactLocation::Coverage),
        (8, document.skipped_regions.len(), FactLocation::Skipped),
        (9, document.diagnostics.len(), FactLocation::Diagnostic),
        (
            10,
            document
                .extensions
                .len()
                .checked_add(external.len())
                .ok_or(NormalizedRebindError::ResourceLimit)?,
            FactLocation::Extension,
        ),
    ];
    let mut scratch = NormalizedIrDocument::empty(document.repository, GENERATION_NEUTRAL_ID);
    scratch.version = document.version;
    for (category, length, constructor) in fact_categories {
        hashers.complete.category(category, length)?;
        hashers.stable.category(category, length)?;
        match constructor(0) {
            FactLocation::Provenance(_) => hashers.provenance.category(category, length)?,
            FactLocation::Coverage(_) | FactLocation::Skipped(_) | FactLocation::Diagnostic(_) => {
                hashers.coverage.category(category, length)?
            }
            _ => {}
        }
        let mut neutral_order = Vec::new();
        neutral_order
            .try_reserve_exact(length)
            .map_err(|_| NormalizedRebindError::ResourceLimit)?;
        for index in 0..length {
            ensure_projection_continues(checkpoint)?;
            if category == 10 && index >= document.extensions.len() {
                let offset = index - document.extensions.len();
                let (neutral, _) = external
                    .get(offset)
                    .ok_or(NormalizedRebindError::IdentityRecipe)?;
                neutral_order.push((*neutral, index));
                continue;
            }
            let location = constructor(index);
            let old_id = location.id(document);
            let new_id = ids
                .get(old_id)
                .ok_or(NormalizedRebindError::IdentityRecipe)?;
            neutral_order.push((new_id, index));
        }
        ensure_projection_continues(checkpoint)?;
        // Rust's in-place sort is an atomic bounded step. The admitted compact
        // workspace bounds its input, while checkpoints bracket the operation.
        neutral_order.sort_unstable();
        ensure_projection_continues(checkpoint)?;
        for pair in neutral_order.windows(2) {
            ensure_projection_continues(checkpoint)?;
            if pair[0].0 == pair[1].0 {
                return Err(NormalizedRebindError::IdentityRecipe);
            }
        }
        for (neutral, index) in neutral_order {
            ensure_projection_continues(checkpoint)?;
            if category == 10 && index >= document.extensions.len() {
                let (_, original) = external
                    .get(index - document.extensions.len())
                    .ok_or(NormalizedRebindError::IdentityRecipe)?;
                let record = source.read(*original)?;
                if record.id != *original {
                    return Err(NormalizedRebindError::IdentityRecipe);
                }
                rdf_digest::require_record(document, &record, limits)?;
                let rebound = rebind_extension(
                    record,
                    document.repository,
                    GENERATION_NEUTRAL_ID,
                    &ids,
                    checkpoint,
                )?;
                if rebound.id != neutral {
                    return Err(NormalizedRebindError::IdentityRecipe);
                }
                hashers.complete.record(&rebound)?;
                hashers.stable.record(&neutral)?;
                continue;
            }
            hash_rebound_fact(
                constructor(index),
                document,
                &ids,
                &mut scratch,
                &mut hashers,
                checkpoint,
            )?;
        }
    }

    let records = checked_record_count(document)?
        .checked_add(
            u64::try_from(external.len()).map_err(|_| NormalizedRebindError::ResourceLimit)?,
        )
        .ok_or(NormalizedRebindError::ResourceLimit)?;
    let coverage_records = document
        .coverage_records
        .len()
        .checked_add(document.skipped_regions.len())
        .and_then(|count| count.checked_add(document.diagnostics.len()))
        .and_then(|count| u64::try_from(count).ok())
        .ok_or(NormalizedRebindError::ResourceLimit)?;
    let provenance_records = u64::try_from(document.provenance.len())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    Ok(CanonicalGenerationNeutralDigests {
        complete: hashers.complete.finish(),
        coverage: hashers.coverage.finish(),
        provenance: hashers.provenance.finish(),
        stable_identities: hashers.stable.finish(),
        records,
        coverage_records,
        provenance_records,
        stable_identities_records: records,
    })
}

/// Estimates temporary graph workspace for streamed neutral projection.
///
/// The estimate covers only compact graph storage. Callers must separately
/// admit the retained document and conservative bounds for the source-record
/// clone and rebound-record buffers that can coexist with this workspace.
///
/// # Errors
///
/// Returns [`NormalizedRebindError::ResourceLimit`] when checked accounting is
/// not representable, or [`NormalizedRebindError::Interrupted`] when the
/// caller checkpoint returns `false`.
pub fn generation_neutral_workspace_bytes(
    document: &NormalizedIrDocument,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<u64, NormalizedRebindError> {
    ensure_projection_continues(&mut checkpoint)?;
    let facts = checked_fact_record_count(document)?;
    let dependencies = checked_dependency_count(document, &mut checkpoint)?;
    let per_fact = u64::try_from(
        std::mem::size_of::<(FactId, FactLocation)>()
            + std::mem::size_of::<(FactId, Option<FactId>)>()
            + std::mem::size_of::<usize>()
            + std::mem::size_of::<usize>()
            + std::mem::size_of::<(FactId, usize)>(),
    )
    .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    let per_dependency = u64::try_from(std::mem::size_of::<(usize, usize)>())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    let bytes = facts
        .checked_mul(per_fact)
        .and_then(|bytes| {
            dependencies
                .checked_mul(per_dependency)
                .and_then(|edges| bytes.checked_add(edges))
        })
        .ok_or(NormalizedRebindError::ResourceLimit)?;
    ensure_projection_continues(&mut checkpoint)?;
    Ok(bytes)
}

impl CanonicalNormalizedFileChunk {
    /// Creates a canonical chunk from one complete file-scoped normalized document.
    ///
    /// The returned digest excludes the source generation by first rebinding
    /// every generation-dependent identity and reference to a fixed neutral
    /// generation. Opaque extensions are rejected because their payloads may
    /// hide generation-bound identities the core cannot rewrite.
    ///
    /// # Errors
    ///
    /// Returns [`NormalizedRebindError`] when the input violates IR limits,
    /// spans multiple file records, contains unsupported extensions, has a
    /// cyclic fact-reference graph, or cannot reconstruct every typed identity.
    pub fn new(
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
    ) -> Result<Self, NormalizedRebindError> {
        Self::new_with_checkpoint(document, limits, extensions, || true)
    }

    /// Creates a complete neutral chunk with cooperative identity and byte checkpoints.
    ///
    /// Validation and canonicalization remain bounded atomic phases bracketed
    /// by checkpoints; graph reconstruction and serialization check throughout.
    ///
    /// # Errors
    ///
    /// Returns the failures from [`Self::new`], or
    /// [`NormalizedRebindError::Interrupted`] when the caller stops work.
    pub fn new_with_checkpoint(
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<Self, NormalizedRebindError> {
        let neutral = CanonicalGenerationNeutralDocument::new_with_checkpoint(
            document,
            limits,
            extensions,
            &mut checkpoint,
        )?;
        let [file] = neutral.document.files.as_slice() else {
            return Err(NormalizedRebindError::NotSingleFile);
        };
        let file = file.id;
        let document = neutral.document;
        let mut writer = ChunkJsonWriter {
            encoded: Vec::new(),
            checkpoint: &mut checkpoint,
            failure: None,
        };
        if serde_json::to_writer(&mut writer, &document).is_err() {
            return Err(writer
                .failure
                .unwrap_or(NormalizedRebindError::IdentityRecipe));
        }
        let encoded = writer.encoded;
        let encoded_bytes = encoded.len();
        let mut hasher = blake3::Hasher::new_derive_key(CHUNK_DIGEST_DOMAIN);
        let length =
            u64::try_from(encoded_bytes).map_err(|_| NormalizedRebindError::ResourceLimit)?;
        hasher.update(&length.to_be_bytes());
        for bytes in encoded.chunks(RECORD_HASH_BUFFER_BYTES) {
            ensure_projection_continues(&mut checkpoint)?;
            hasher.update(bytes);
        }
        ensure_projection_continues(&mut checkpoint)?;
        Ok(Self {
            document,
            file,
            digest: ContentHash::from_bytes(*hasher.finalize().as_bytes()),
            encoded_bytes,
        })
    }

    /// Returns the single file owned by this chunk.
    #[must_use]
    pub const fn file(&self) -> FileId {
        self.file
    }

    /// Returns the generation-independent canonical chunk digest.
    #[must_use]
    pub const fn digest(&self) -> ContentHash {
        self.digest
    }

    /// Returns the canonical encoded byte charge used by bounded retention.
    #[must_use]
    pub const fn encoded_bytes(&self) -> usize {
        self.encoded_bytes
    }

    /// Consumes the chunk into its complete generation-neutral canonical document.
    ///
    /// Callers encoding a process-local reuse artifact can move this document
    /// into their encoder and release it after completion instead of retaining
    /// an uncompressed copy alongside encoded storage.
    #[must_use]
    pub fn into_document(self) -> NormalizedIrDocument {
        self.document
    }

    /// Rebinds the complete chunk to one child generation.
    ///
    /// # Errors
    ///
    /// Returns [`NormalizedRebindError`] if current limits or extension policy
    /// no longer accept the chunk, or if a complete identity reconstruction
    /// cannot be proven.
    pub fn rebind(
        &self,
        generation: GenerationId,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
    ) -> Result<NormalizedIrDocument, NormalizedRebindError> {
        self.rebind_with_checkpoint(generation, limits, extensions, || true)
    }

    /// Rebinds every identity and reference with cooperative graph checkpoints.
    ///
    /// # Errors
    ///
    /// Returns the failures from [`Self::rebind`], or
    /// [`NormalizedRebindError::Interrupted`] when the caller stops work.
    pub fn rebind_with_checkpoint(
        &self,
        generation: GenerationId,
        limits: &IrLimits,
        extensions: &ExtensionSupport,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<NormalizedIrDocument, NormalizedRebindError> {
        ensure_projection_continues(&mut checkpoint)?;
        rebind_document_with_map_with_checkpoint(
            self.document.clone(),
            generation,
            limits,
            extensions,
            checkpoint,
        )
        .map(|(document, _)| document)
    }
}

struct ChunkJsonWriter<'a, F> {
    encoded: Vec<u8>,
    checkpoint: &'a mut F,
    failure: Option<NormalizedRebindError>,
}

impl<F: FnMut() -> bool> std::io::Write for ChunkJsonWriter<'_, F> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let result = (|| {
            ensure_projection_continues(self.checkpoint)?;
            let count = bytes.len().min(RECORD_HASH_BUFFER_BYTES);
            self.encoded
                .try_reserve(count)
                .map_err(|_| NormalizedRebindError::ResourceLimit)?;
            self.encoded.extend_from_slice(&bytes[..count]);
            Ok(count)
        })();
        result.map_err(|failure| {
            self.failure = Some(failure);
            std::io::Error::other("canonical chunk serialization stopped")
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Fail-closed normalized-chunk construction or rebind failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NormalizedRebindError {
    /// The document did not contain exactly one owned file record.
    #[error("normalized reuse chunk is not file scoped")]
    NotSingleFile,
    /// An extension namespace has no complete core-owned rebind recipe.
    #[error("normalized reuse chunk contains an unsupported extension")]
    UnsupportedExtension,
    /// Fact references form a cycle and therefore have no deterministic rebind order.
    #[error("normalized reuse chunk contains cyclic fact references")]
    CyclicFactReferences,
    /// A referenced fact was missing from the bounded chunk.
    #[error("normalized reuse chunk contains an external fact reference")]
    ExternalFactReference,
    /// A typed fact or extension identity could not be reconstructed.
    #[error("normalized reuse identity reconstruction failed")]
    IdentityRecipe,
    /// The document violated the normalized IR contract or configured limits.
    #[error("normalized reuse chunk is invalid")]
    InvalidDocument,
    /// Checked byte or record accounting exceeded the platform representation.
    #[error("normalized reuse chunk exceeded its resource limit")]
    ResourceLimit,
    /// A caller checkpoint interrupted generation-neutral projection.
    #[error("normalized generation-neutral projection was interrupted")]
    Interrupted,
}

impl From<IrDocumentValidationError> for NormalizedRebindError {
    fn from(_: IrDocumentValidationError) -> Self {
        Self::InvalidDocument
    }
}

struct ProjectionHasher {
    hasher: blake3::Hasher,
}

struct LogicalProjectionHashers {
    complete: ProjectionHasher,
    coverage: ProjectionHasher,
    provenance: ProjectionHasher,
    stable: ProjectionHasher,
}

impl LogicalProjectionHashers {
    fn new() -> Self {
        Self {
            complete: ProjectionHasher::new("rootlight.ir.logical.complete/1"),
            coverage: ProjectionHasher::new("rootlight.ir.logical.coverage/1"),
            provenance: ProjectionHasher::new("rootlight.ir.logical.provenance/1"),
            stable: ProjectionHasher::new("rootlight.ir.logical.stable-identities/1"),
        }
    }
}

impl ProjectionHasher {
    fn new(context: &'static str) -> Self {
        Self {
            hasher: blake3::Hasher::new_derive_key(context),
        }
    }

    fn category(&mut self, discriminator: u8, records: usize) -> Result<(), NormalizedRebindError> {
        let records = u64::try_from(records).map_err(|_| NormalizedRebindError::ResourceLimit)?;
        self.hasher.update(&[discriminator]);
        self.hasher.update(&records.to_be_bytes());
        Ok(())
    }

    fn record(&mut self, record: &impl Serialize) -> Result<(), NormalizedRebindError> {
        let (bytes, digest) = serialized_record_digest(record)?;
        self.record_digest(bytes, &digest);
        Ok(())
    }

    fn record_digest(&mut self, bytes: u64, digest: &blake3::Hash) {
        self.hasher.update(&bytes.to_be_bytes());
        self.hasher.update(digest.as_bytes());
    }

    fn record_with_secondary(
        &mut self,
        secondary: &mut Self,
        record: &impl Serialize,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<(), NormalizedRebindError> {
        // Both projections commit the same record-domain bytes. Reusing this
        // digest avoids serializing large coverage/provenance records twice.
        let (bytes, digest) = serialized_record_digest(record)?;
        self.record_digest(bytes, &digest);
        ensure_projection_continues(checkpoint)?;
        secondary.record_digest(bytes, &digest);
        Ok(())
    }

    fn finish(self) -> ContentHash {
        ContentHash::from_bytes(*self.hasher.finalize().as_bytes())
    }
}

const RECORD_HASH_BUFFER_BYTES: usize = 4 * 1024;

fn serialized_record_digest(
    record: &impl Serialize,
) -> Result<(u64, blake3::Hash), NormalizedRebindError> {
    let mut record_hasher = RecordHasher {
        hasher: blake3::Hasher::new_derive_key("rootlight.ir.logical.record/1"),
        bytes: 0,
        pending: [0; RECORD_HASH_BUFFER_BYTES],
        pending_len: 0,
    };
    serde_json::to_writer(&mut record_hasher, record)
        .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
    Ok((record_hasher.bytes, record_hasher.finish()))
}

struct RecordHasher {
    hasher: blake3::Hasher,
    bytes: u64,
    pending: [u8; RECORD_HASH_BUFFER_BYTES],
    pending_len: usize,
}

impl RecordHasher {
    fn flush_pending(&mut self) {
        if self.pending_len != 0 {
            self.hasher.update(&self.pending[..self.pending_len]);
            self.pending_len = 0;
        }
    }

    fn finish(mut self) -> blake3::Hash {
        self.flush_pending();
        self.hasher.finalize()
    }
}

impl std::io::Write for RecordHasher {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| std::io::Error::other("record byte length is not representable"))?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .ok_or_else(|| std::io::Error::other("record byte accounting overflowed"))?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            if self.pending_len == 0 && remaining.len() >= RECORD_HASH_BUFFER_BYTES {
                let complete =
                    remaining.len() / RECORD_HASH_BUFFER_BYTES * RECORD_HASH_BUFFER_BYTES;
                self.hasher.update(&remaining[..complete]);
                remaining = &remaining[complete..];
                continue;
            }
            let count = remaining
                .len()
                .min(RECORD_HASH_BUFFER_BYTES - self.pending_len);
            self.pending[self.pending_len..self.pending_len + count]
                .copy_from_slice(&remaining[..count]);
            self.pending_len += count;
            remaining = &remaining[count..];
            if self.pending_len == RECORD_HASH_BUFFER_BYTES {
                self.flush_pending();
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_pending();
        Ok(())
    }
}

#[derive(Clone)]
enum FactNode {
    Occurrence(OccurrenceRecord),
    Relation(RelationRecord),
    Provenance(ProvenanceRecord),
    SourceMapping(SourceMappingRecord),
    Coverage(CoverageRecord),
    Skipped(SkippedRegion),
    Diagnostic(DiagnosticRecord),
    Extension(ExtensionEnvelope),
}

enum FactNodeRef<'a> {
    Occurrence(&'a OccurrenceRecord),
    Relation(&'a RelationRecord),
    Provenance(&'a ProvenanceRecord),
    SourceMapping(&'a SourceMappingRecord),
    Coverage(&'a CoverageRecord),
    Skipped(&'a SkippedRegion),
    Diagnostic(&'a DiagnosticRecord),
    Extension(&'a ExtensionEnvelope),
}

impl FactNodeRef<'_> {
    fn dependencies(
        &self,
        dependencies: &mut Vec<FactId>,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<(), NormalizedRebindError> {
        ensure_projection_continues(checkpoint)?;
        dependencies.clear();
        let capacity = match self {
            Self::Occurrence(record) => 1_usize.checked_add(record.evidence.derivation.len()),
            Self::Relation(record) => 3_usize.checked_add(record.evidence.derivation.len()),
            Self::Provenance(record) => Some(record.derivation_parents.len()),
            Self::SourceMapping(record) => 1_usize.checked_add(record.evidence.derivation.len()),
            Self::Coverage(record) => 1_usize.checked_add(record.evidence.derivation.len()),
            Self::Skipped(record) => 1_usize.checked_add(record.evidence.derivation.len()),
            Self::Diagnostic(record) => 1_usize.checked_add(record.evidence.derivation.len()),
            Self::Extension(record) => 2_usize.checked_add(record.evidence.derivation.len()),
        }
        .ok_or(NormalizedRebindError::ResourceLimit)?;
        dependencies
            .try_reserve_exact(capacity)
            .map_err(|_| NormalizedRebindError::ResourceLimit)?;
        match self {
            Self::Occurrence(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Relation(record) => {
                dependencies.push(record.provenance);
                collect_endpoint_dependency(record.subject, dependencies);
                collect_endpoint_dependency(record.object, dependencies);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Provenance(record) => {
                collect_fact_ref_dependencies(
                    &record.derivation_parents,
                    dependencies,
                    checkpoint,
                )?;
            }
            Self::SourceMapping(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Coverage(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Skipped(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Diagnostic(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
            }
            Self::Extension(record) => {
                dependencies.push(record.provenance);
                collect_evidence_dependencies(&record.evidence, dependencies, checkpoint)?;
                if record.namespace == LEXICAL_EXTENSION_NAMESPACE {
                    if record.version == LEXICAL_SUMMARY_BATCH_VERSION
                        || record.version == crate::LEXICAL_SIGNATURE_BATCH_VERSION
                    {
                        let children = if record.version == crate::LEXICAL_SIGNATURE_BATCH_VERSION {
                            crate::decode_lexical_signature_batch_envelope_with_checkpoint(
                                record,
                                &mut *checkpoint,
                            )
                        } else {
                            decode_lexical_summary_batch_envelope(record)
                        };
                        ensure_projection_continues(checkpoint)?;
                        for child in children.map_err(|_| NormalizedRebindError::IdentityRecipe)? {
                            ensure_projection_continues(checkpoint)?;
                            let evidence = decode_lexical_evidence_envelope(&child)
                                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
                            // Version 5 authenticates the exact child-subject union
                            // already collected from the outer evidence. Avoid a
                            // second hidden fan-in outside the dependency charge.
                            if record.version != crate::LEXICAL_SIGNATURE_BATCH_VERSION {
                                collect_fact_ref_dependency(evidence.subject(), dependencies);
                            }
                        }
                    } else {
                        let evidence = decode_lexical_evidence_envelope(record)
                            .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
                        collect_fact_ref_dependency(evidence.subject(), dependencies);
                    }
                }
            }
        }
        ensure_projection_continues(checkpoint)?;
        // A single fact can carry a bounded derivation fan-in. Sorting is
        // in-place and therefore allocation-free; checkpoints bracket it.
        dependencies.sort_unstable();
        ensure_projection_continues(checkpoint)?;
        dependencies.dedup();
        Ok(())
    }
}

fn canonical_preserving_extensions(
    document: NormalizedIrDocument,
    limits: &IrLimits,
    extensions: &ExtensionSupport,
) -> Result<NormalizedIrDocument, NormalizedRebindError> {
    let mut preservation = extensions.clone();
    preservation.unknown_noncritical = UnknownNoncriticalExtensionPolicy::Preserve;
    canonicalize_ir_document(document, limits, &preservation).map_err(Into::into)
}

fn require_supported_extensions_with_checkpoint(
    document: &NormalizedIrDocument,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(), NormalizedRebindError> {
    for extension in &document.extensions {
        ensure_projection_continues(checkpoint)?;
        if !matches!(
            extension.namespace.as_str(),
            FILE_IDENTITY_CLAIM_NAMESPACE
                | crate::AGGREGATE_SOURCE_RECOVERY_NAMESPACE
                | crate::AGGREGATE_SOURCE_ORIGIN_NAMESPACE
                | SYMBOL_IDENTITY_CLAIM_NAMESPACE
                | LEXICAL_EXTENSION_NAMESPACE
                | PERL_BINDING_NAMESPACE
                | FSHARP_BINDING_NAMESPACE
                | GROOVY_BINDING_NAMESPACE
                | crate::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_KEY_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_JSX_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
                | crate::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
                | crate::TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE
                | crate::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                | crate::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                | crate::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE
                | RUST_DIRECT_CALL_NAMESPACE
                | RDF_STATEMENT_NAMESPACE
                | DQL_QUERY_NAMESPACE
                | GITIGNORE_PROGRAM_NAMESPACE
                | CODEOWNERS_PROGRAM_NAMESPACE
                | GROOVY_TYPE_LOOKUP_NAMESPACE
                | GROOVY_CALLABLE_NAMESPACE
                | GROOVY_MEMBER_NAMESPACE
                | GROOVY_CALL_LOOKUP_NAMESPACE
                | GROOVY_STATIC_IMPORT_NAMESPACE
                | GROOVY_VALUE_LOOKUP_NAMESPACE
                | VBA_COMPILATION_NAMESPACE
        ) {
            return Err(NormalizedRebindError::UnsupportedExtension);
        }
    }
    ensure_projection_continues(checkpoint)
}

#[derive(Clone, Copy)]
enum FactLocation {
    Occurrence(usize),
    Relation(usize),
    Provenance(usize),
    SourceMapping(usize),
    Coverage(usize),
    Skipped(usize),
    Diagnostic(usize),
    Extension(usize),
}

impl FactLocation {
    fn id(self, document: &NormalizedIrDocument) -> FactId {
        match self {
            Self::Occurrence(index) => document.occurrences[index].id,
            Self::Relation(index) => document.relations[index].id,
            Self::Provenance(index) => document.provenance[index].id,
            Self::SourceMapping(index) => document.source_mappings[index].id,
            Self::Coverage(index) => document.coverage_records[index].id,
            Self::Skipped(index) => document.skipped_regions[index].id,
            Self::Diagnostic(index) => document.diagnostics[index].id,
            Self::Extension(index) => document.extensions[index].id,
        }
    }

    fn node(self, document: &NormalizedIrDocument) -> FactNode {
        match self {
            Self::Occurrence(index) => FactNode::Occurrence(document.occurrences[index].clone()),
            Self::Relation(index) => FactNode::Relation(document.relations[index].clone()),
            Self::Provenance(index) => FactNode::Provenance(document.provenance[index].clone()),
            Self::SourceMapping(index) => {
                FactNode::SourceMapping(document.source_mappings[index].clone())
            }
            Self::Coverage(index) => FactNode::Coverage(document.coverage_records[index].clone()),
            Self::Skipped(index) => FactNode::Skipped(document.skipped_regions[index].clone()),
            Self::Diagnostic(index) => FactNode::Diagnostic(document.diagnostics[index].clone()),
            Self::Extension(index) => FactNode::Extension(document.extensions[index].clone()),
        }
    }

    fn node_ref(self, document: &NormalizedIrDocument) -> FactNodeRef<'_> {
        match self {
            Self::Occurrence(index) => FactNodeRef::Occurrence(&document.occurrences[index]),
            Self::Relation(index) => FactNodeRef::Relation(&document.relations[index]),
            Self::Provenance(index) => FactNodeRef::Provenance(&document.provenance[index]),
            Self::SourceMapping(index) => {
                FactNodeRef::SourceMapping(&document.source_mappings[index])
            }
            Self::Coverage(index) => FactNodeRef::Coverage(&document.coverage_records[index]),
            Self::Skipped(index) => FactNodeRef::Skipped(&document.skipped_regions[index]),
            Self::Diagnostic(index) => FactNodeRef::Diagnostic(&document.diagnostics[index]),
            Self::Extension(index) => FactNodeRef::Extension(&document.extensions[index]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FactIdMap {
    entries: Vec<(FactId, Option<FactId>)>,
}

impl FactIdMap {
    fn new(locations: &[(FactId, FactLocation)]) -> Result<Self, NormalizedRebindError> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(locations.len())
            .map_err(|_| NormalizedRebindError::ResourceLimit)?;
        entries.extend(locations.iter().map(|(id, _)| (*id, None)));
        Ok(Self { entries })
    }

    fn index(&self, id: FactId) -> Result<usize, NormalizedRebindError> {
        self.entries
            .binary_search_by_key(&id, |(candidate, _)| *candidate)
            .map_err(|_| NormalizedRebindError::ExternalFactReference)
    }

    fn get(&self, id: FactId) -> Option<FactId> {
        self.entries
            .binary_search_by_key(&id, |(candidate, _)| *candidate)
            .ok()
            .and_then(|index| self.entries[index].1)
    }

    fn set(&mut self, index: usize, id: FactId) -> Result<(), NormalizedRebindError> {
        let slot = self
            .entries
            .get_mut(index)
            .ok_or(NormalizedRebindError::IdentityRecipe)?;
        if slot.1.replace(id).is_some() {
            return Err(NormalizedRebindError::IdentityRecipe);
        }
        Ok(())
    }
}

fn fact_locations(
    document: &NormalizedIrDocument,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<Vec<(FactId, FactLocation)>, NormalizedRebindError> {
    let total = usize::try_from(checked_fact_record_count(document)?)
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    let mut locations = Vec::new();
    locations
        .try_reserve_exact(total)
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    type FactCategory = (usize, fn(usize) -> FactLocation);
    let categories: [FactCategory; 8] = [
        (document.occurrences.len(), FactLocation::Occurrence),
        (document.relations.len(), FactLocation::Relation),
        (document.provenance.len(), FactLocation::Provenance),
        (document.source_mappings.len(), FactLocation::SourceMapping),
        (document.coverage_records.len(), FactLocation::Coverage),
        (document.skipped_regions.len(), FactLocation::Skipped),
        (document.diagnostics.len(), FactLocation::Diagnostic),
        (document.extensions.len(), FactLocation::Extension),
    ];
    for (length, constructor) in categories {
        for index in 0..length {
            ensure_projection_continues(checkpoint)?;
            let location = constructor(index);
            locations.push((location.id(document), location));
        }
    }
    ensure_projection_continues(checkpoint)?;
    // Sorting by persisted identity is an in-place bounded step. Checkpoints
    // immediately before and after keep cancellation latency explicit.
    locations.sort_unstable_by_key(|(id, _)| *id);
    ensure_projection_continues(checkpoint)?;
    for pair in locations.windows(2) {
        ensure_projection_continues(checkpoint)?;
        if pair[0].0 == pair[1].0 {
            return Err(NormalizedRebindError::InvalidDocument);
        }
    }
    Ok(locations)
}

fn derive_fact_id_map(
    document: &NormalizedIrDocument,
    generation: GenerationId,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<FactIdMap, NormalizedRebindError> {
    let locations = fact_locations(document, &mut checkpoint)?;
    let mut ids = FactIdMap::new(&locations)?;
    let mut indegrees = Vec::new();
    indegrees
        .try_reserve_exact(locations.len())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    indegrees.resize(locations.len(), 0_usize);
    let mut edges = Vec::<(usize, usize)>::new();
    let dependency_capacity = usize::try_from(checked_dependency_count(document, &mut checkpoint)?)
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    edges
        .try_reserve_exact(dependency_capacity)
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    // Each fact has bounded fan-in; retain the scratch allocation across facts.
    let mut dependencies = Vec::new();
    for (node_index, (_, location)) in locations.iter().enumerate() {
        ensure_projection_continues(&mut checkpoint)?;
        location
            .node_ref(document)
            .dependencies(&mut dependencies, &mut checkpoint)?;
        for &dependency in &dependencies {
            ensure_projection_continues(&mut checkpoint)?;
            let dependency_index = ids.index(dependency)?;
            edges.push((dependency_index, node_index));
            indegrees[node_index] = indegrees[node_index]
                .checked_add(1)
                .ok_or(NormalizedRebindError::ResourceLimit)?;
        }
    }
    ensure_projection_continues(&mut checkpoint)?;
    // Edge sorting is in-place over the pre-admitted compact graph buffer.
    edges.sort_unstable();
    ensure_projection_continues(&mut checkpoint)?;

    let mut ready = Vec::new();
    ready
        .try_reserve_exact(locations.len())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    for (index, indegree) in indegrees.iter().enumerate() {
        ensure_projection_continues(&mut checkpoint)?;
        if *indegree == 0 {
            ready.push(index);
        }
    }
    let mut processed = 0_usize;
    let mut scratch = NormalizedIrDocument::empty(document.repository, generation);
    scratch.version = document.version;
    while let Some(node_index) = ready.pop() {
        ensure_projection_continues(&mut checkpoint)?;
        let location = locations
            .get(node_index)
            .map(|(_, location)| *location)
            .ok_or(NormalizedRebindError::IdentityRecipe)?;
        clear_fact_records(&mut scratch);
        let new_id = rebind_node(
            location.node(document),
            TypedFactIdentity::Derive,
            document.repository,
            generation,
            &ids,
            &mut scratch,
            &mut checkpoint,
        )?;
        ids.set(node_index, new_id)?;
        processed = processed
            .checked_add(1)
            .ok_or(NormalizedRebindError::ResourceLimit)?;
        let start = edges.partition_point(|(dependency, _)| *dependency < node_index);
        let end = edges.partition_point(|(dependency, _)| *dependency <= node_index);
        for (_, dependent) in &edges[start..end] {
            ensure_projection_continues(&mut checkpoint)?;
            let indegree = indegrees
                .get_mut(*dependent)
                .ok_or(NormalizedRebindError::IdentityRecipe)?;
            *indegree = indegree
                .checked_sub(1)
                .ok_or(NormalizedRebindError::IdentityRecipe)?;
            if *indegree == 0 {
                ready.push(*dependent);
            }
        }
    }
    if processed != locations.len() {
        return Err(NormalizedRebindError::CyclicFactReferences);
    }
    Ok(ids)
}

// Reuse the projection vectors while ensuring no prior fact enters the next identity or hash.
fn clear_fact_records(document: &mut NormalizedIrDocument) {
    document.occurrences.clear();
    document.relations.clear();
    document.provenance.clear();
    document.source_mappings.clear();
    document.coverage_records.clear();
    document.skipped_regions.clear();
    document.diagnostics.clear();
    document.extensions.clear();
}

#[cfg(test)]
fn rebind_document(
    document: NormalizedIrDocument,
    generation: GenerationId,
    limits: &IrLimits,
    extensions: &ExtensionSupport,
) -> Result<NormalizedIrDocument, NormalizedRebindError> {
    rebind_document_with_map(document, generation, limits, extensions).map(|(document, _)| document)
}

#[cfg(test)]
fn rebind_document_with_map(
    document: NormalizedIrDocument,
    generation: GenerationId,
    limits: &IrLimits,
    extensions: &ExtensionSupport,
) -> Result<(NormalizedIrDocument, FactIdMap), NormalizedRebindError> {
    rebind_document_with_map_with_checkpoint(document, generation, limits, extensions, || true)
}

fn rebind_document_with_map_with_checkpoint(
    document: NormalizedIrDocument,
    generation: GenerationId,
    limits: &IrLimits,
    extensions: &ExtensionSupport,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<(NormalizedIrDocument, FactIdMap), NormalizedRebindError> {
    ensure_projection_continues(&mut checkpoint)?;
    require_supported_extensions_with_checkpoint(&document, &mut checkpoint)?;
    let mut rebound = NormalizedIrDocument::empty(document.repository, generation);
    rebound.version = document.version;
    let ids = derive_fact_id_map(&document, generation, &mut checkpoint)?;
    for (_, location) in fact_locations(&document, &mut checkpoint)? {
        rebind_node(
            location.node(&document),
            TypedFactIdentity::Derive,
            document.repository,
            generation,
            &ids,
            &mut rebound,
            &mut checkpoint,
        )?;
    }

    rebound
        .files
        .try_reserve_exact(document.files.len())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    for record in document.files {
        rebound
            .files
            .push(rebind_file(record, generation, &ids, &mut checkpoint)?);
    }
    rebound
        .entities
        .try_reserve_exact(document.entities.len())
        .map_err(|_| NormalizedRebindError::ResourceLimit)?;
    for record in document.entities {
        rebound
            .entities
            .push(rebind_entity(record, generation, &ids, &mut checkpoint)?);
    }
    let rebound = canonical_preserving_extensions(rebound, limits, extensions)?;
    ensure_projection_continues(&mut checkpoint)?;
    Ok((rebound, ids))
}

// The neutral projection first derives every ID in dependency order. Its second
// pass remaps the same immutable records for hashing, so typed recipes can reuse
// that local proof instead of allocating and serializing each recipe again.
enum TypedFactIdentity {
    Derive,
    Reuse(FactId),
}

impl TypedFactIdentity {
    fn resolve(
        self,
        derive: impl FnOnce() -> Result<FactId, crate::FactIdentityRecipeError>,
    ) -> Result<FactId, NormalizedRebindError> {
        match self {
            Self::Derive => derive().map_err(|_| NormalizedRebindError::IdentityRecipe),
            Self::Reuse(id) => Ok(id),
        }
    }
}

fn rebind_node(
    node: FactNode,
    identity: TypedFactIdentity,
    repository: rootlight_ids::RepositoryId,
    generation: GenerationId,
    ids: &FactIdMap,
    target: &mut NormalizedIrDocument,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<FactId, NormalizedRebindError> {
    ensure_projection_continues(checkpoint)?;
    match node {
        FactNode::Occurrence(mut record) => {
            record.generation = generation;
            record.source = rebind_source(record.source, generation);
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_occurrence_record_id(&record))?;
            let id = record.id;
            target.occurrences.push(record);
            Ok(id)
        }
        FactNode::Relation(mut record) => {
            record.generation = generation;
            record.subject = rebind_endpoint(record.subject, ids)?;
            record.object = rebind_endpoint(record.object, ids)?;
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_relation_record_id(&record))?;
            let id = record.id;
            target.relations.push(record);
            Ok(id)
        }
        FactNode::Provenance(mut record) => {
            record.generation = generation;
            for source in &mut record.input_sources {
                ensure_projection_continues(checkpoint)?;
                *source = rebind_source(source.clone(), generation);
            }
            for source in &mut record.evidence_sources {
                ensure_projection_continues(checkpoint)?;
                *source = rebind_source(source.clone(), generation);
            }
            for reference in &mut record.derivation_parents {
                ensure_projection_continues(checkpoint)?;
                *reference = rebind_fact_ref(*reference, ids)?;
            }
            ensure_projection_continues(checkpoint)?;
            record.derivation_parents.sort_unstable();
            ensure_projection_continues(checkpoint)?;
            record.derivation_parents.dedup();
            record.id = identity.resolve(|| derive_provenance_record_id(&record))?;
            let id = record.id;
            target.provenance.push(record);
            Ok(id)
        }
        FactNode::SourceMapping(mut record) => {
            record.generation = generation;
            record.from = rebind_source(record.from, generation);
            record.to = rebind_source(record.to, generation);
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_source_mapping_record_id(&record))?;
            let id = record.id;
            target.source_mappings.push(record);
            Ok(id)
        }
        FactNode::Coverage(mut record) => {
            record.generation = generation;
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_coverage_record_id(&record))?;
            let id = record.id;
            target.coverage_records.push(record);
            Ok(id)
        }
        FactNode::Skipped(mut record) => {
            record.generation = generation;
            record.source = rebind_source(record.source, generation);
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_skipped_region_id(&record))?;
            let id = record.id;
            target.skipped_regions.push(record);
            Ok(id)
        }
        FactNode::Diagnostic(mut record) => {
            record.generation = generation;
            record.source = record
                .source
                .map(|source| rebind_source(source, generation));
            record.provenance = remap_id(record.provenance, ids)?;
            record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
            record.id = identity.resolve(|| derive_diagnostic_record_id(&record))?;
            let id = record.id;
            target.diagnostics.push(record);
            Ok(id)
        }
        FactNode::Extension(record) => {
            ensure_projection_continues(checkpoint)?;
            let extension = rebind_extension(record, repository, generation, ids, checkpoint)?;
            ensure_projection_continues(checkpoint)?;
            let id = extension.id;
            target.extensions.push(extension);
            Ok(id)
        }
    }
}

fn hash_rebound_fact(
    location: FactLocation,
    document: &NormalizedIrDocument,
    ids: &FactIdMap,
    scratch: &mut NormalizedIrDocument,
    hashers: &mut LogicalProjectionHashers,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(), NormalizedRebindError> {
    ensure_projection_continues(checkpoint)?;
    clear_fact_records(scratch);
    let mapped_id = ids
        .get(location.id(document))
        .ok_or(NormalizedRebindError::IdentityRecipe)?;
    let id = rebind_node(
        location.node(document),
        TypedFactIdentity::Reuse(mapped_id),
        document.repository,
        GENERATION_NEUTRAL_ID,
        ids,
        scratch,
        checkpoint,
    )?;
    ensure_projection_continues(checkpoint)?;
    match location {
        FactLocation::Occurrence(_) => hashers.complete.record(&scratch.occurrences[0])?,
        FactLocation::Relation(_) => hashers.complete.record(&scratch.relations[0])?,
        FactLocation::Provenance(_) => {
            hashers.complete.record_with_secondary(
                &mut hashers.provenance,
                &scratch.provenance[0],
                checkpoint,
            )?;
        }
        FactLocation::SourceMapping(_) => hashers.complete.record(&scratch.source_mappings[0])?,
        FactLocation::Coverage(_) => {
            hashers.complete.record_with_secondary(
                &mut hashers.coverage,
                &scratch.coverage_records[0],
                checkpoint,
            )?;
        }
        FactLocation::Skipped(_) => {
            hashers.complete.record_with_secondary(
                &mut hashers.coverage,
                &scratch.skipped_regions[0],
                checkpoint,
            )?;
        }
        FactLocation::Diagnostic(_) => {
            hashers.complete.record_with_secondary(
                &mut hashers.coverage,
                &scratch.diagnostics[0],
                checkpoint,
            )?;
        }
        FactLocation::Extension(_) => hashers.complete.record(&scratch.extensions[0])?,
    }
    ensure_projection_continues(checkpoint)?;
    hashers.stable.record(&id)
}

fn checked_record_count(document: &NormalizedIrDocument) -> Result<u64, NormalizedRebindError> {
    [
        document.files.len(),
        document.entities.len(),
        document.occurrences.len(),
        document.relations.len(),
        document.provenance.len(),
        document.source_mappings.len(),
        document.coverage_records.len(),
        document.skipped_regions.len(),
        document.diagnostics.len(),
        document.extensions.len(),
    ]
    .into_iter()
    .try_fold(0_usize, |total, length| {
        total
            .checked_add(length)
            .ok_or(NormalizedRebindError::ResourceLimit)
    })
    .and_then(|records| u64::try_from(records).map_err(|_| NormalizedRebindError::ResourceLimit))
}

fn checked_fact_record_count(
    document: &NormalizedIrDocument,
) -> Result<u64, NormalizedRebindError> {
    [
        document.occurrences.len(),
        document.relations.len(),
        document.provenance.len(),
        document.source_mappings.len(),
        document.coverage_records.len(),
        document.skipped_regions.len(),
        document.diagnostics.len(),
        document.extensions.len(),
    ]
    .into_iter()
    .try_fold(0_usize, |total, length| {
        total
            .checked_add(length)
            .ok_or(NormalizedRebindError::ResourceLimit)
    })
    .and_then(|records| u64::try_from(records).map_err(|_| NormalizedRebindError::ResourceLimit))
}

fn checked_dependency_count(
    document: &NormalizedIrDocument,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<u64, NormalizedRebindError> {
    let mut dependencies = 0_usize;
    let mut add = |fixed: usize, derivations: usize| -> Result<(), NormalizedRebindError> {
        dependencies = dependencies
            .checked_add(fixed)
            .and_then(|total| total.checked_add(derivations))
            .ok_or(NormalizedRebindError::ResourceLimit)?;
        Ok(())
    };
    for record in &document.occurrences {
        ensure_projection_continues(checkpoint)?;
        add(1, record.evidence.derivation.len())?;
    }
    for record in &document.relations {
        ensure_projection_continues(checkpoint)?;
        add(3, record.evidence.derivation.len())?;
    }
    for record in &document.provenance {
        ensure_projection_continues(checkpoint)?;
        add(0, record.derivation_parents.len())?;
    }
    for record in &document.source_mappings {
        ensure_projection_continues(checkpoint)?;
        add(1, record.evidence.derivation.len())?;
    }
    for record in &document.coverage_records {
        ensure_projection_continues(checkpoint)?;
        add(1, record.evidence.derivation.len())?;
    }
    for record in &document.skipped_regions {
        ensure_projection_continues(checkpoint)?;
        add(1, record.evidence.derivation.len())?;
    }
    for record in &document.diagnostics {
        ensure_projection_continues(checkpoint)?;
        add(1, record.evidence.derivation.len())?;
    }
    for record in &document.extensions {
        ensure_projection_continues(checkpoint)?;
        add(2, record.evidence.derivation.len())?;
    }
    ensure_projection_continues(checkpoint)?;
    u64::try_from(dependencies).map_err(|_| NormalizedRebindError::ResourceLimit)
}

fn rebind_extension(
    extension: ExtensionEnvelope,
    repository: rootlight_ids::RepositoryId,
    generation: GenerationId,
    ids: &FactIdMap,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<ExtensionEnvelope, NormalizedRebindError> {
    let provenance = remap_id(extension.provenance, ids)?;
    if extension.namespace == crate::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE {
        let chunk = crate::decode_typescript_program_capture_envelope(&extension)
            .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
        return crate::new_typescript_program_capture_envelope(
            repository,
            generation,
            provenance,
            chunk.provider,
            &chunk,
        )
        .map_err(|_| NormalizedRebindError::IdentityRecipe);
    }
    if extension.namespace == crate::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE {
        crate::verify_typescript_compiler_property_capture(&extension)
            .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
        let evidence = rebind_evidence(extension.evidence, generation, ids, checkpoint)?;
        return crate::new_typescript_compiler_property_capture(
            repository,
            generation,
            provenance,
            &evidence.derivation,
        )
        .map_err(|_| NormalizedRebindError::IdentityRecipe);
    }
    let source = extension
        .evidence
        .source
        .clone()
        .map(|source| rebind_source(source, generation))
        .ok_or(NormalizedRebindError::IdentityRecipe)?;
    match extension.namespace.as_str() {
        crate::AGGREGATE_SOURCE_RECOVERY_NAMESPACE => {
            let cause = crate::decode_aggregate_source_recovery_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_aggregate_source_recovery_envelope(
                repository, generation, provenance, source, cause,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::AGGREGATE_SOURCE_ORIGIN_NAMESPACE => {
            let (derived, container) = crate::decode_aggregate_source_origin_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_aggregate_source_origin_envelope(
                repository,
                generation,
                provenance,
                source,
                rebind_source(derived, generation),
                rebind_source(container, generation),
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        VBA_COMPILATION_NAMESPACE => {
            let evidence = decode_vba_compilation_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_vba_compilation_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_VALUE_LOOKUP_NAMESPACE => {
            let (evidence, encoding) =
                decode_groovy_value_lookup_envelope_with_encoding(&extension)
                    .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_value_lookup_envelope_with_encoding(
                repository, generation, provenance, source, evidence, encoding,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_CALL_LOOKUP_NAMESPACE => {
            let (evidence, encoding) = decode_groovy_call_lookup_envelope_with_encoding(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_call_lookup_envelope_with_encoding(
                repository, generation, provenance, source, evidence, encoding,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_STATIC_IMPORT_NAMESPACE => {
            let (evidence, encoding) =
                decode_groovy_static_import_envelope_with_encoding(&extension)
                    .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_static_import_envelope_with_encoding(
                repository, generation, provenance, source, evidence, encoding,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_CALLABLE_NAMESPACE => {
            let evidence = decode_groovy_callable_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_callable_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_MEMBER_NAMESPACE => {
            let evidence = decode_groovy_member_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_member_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_TYPE_LOOKUP_NAMESPACE => {
            let evidence = decode_groovy_type_lookup_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_type_lookup_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_MODULE_IMPORT_NAMESPACE => {
            let import = crate::decode_typescript_module_import_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_typescript_module_import_envelope(
                repository, generation, provenance, source, &import,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_MODULE_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_module_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            proof.target = rebind_source(proof.target, generation);
            for profile in &mut proof.profiles {
                ensure_projection_continues(checkpoint)?;
                for source in &mut profile.configuration_sources {
                    ensure_projection_continues(checkpoint)?;
                    *source = rebind_source(source.clone(), generation);
                }
                for lookup in &mut profile.lookups {
                    ensure_projection_continues(checkpoint)?;
                    lookup.source = lookup
                        .source
                        .take()
                        .map(|source| rebind_source(source, generation));
                }
            }
            let evidence =
                rebind_evidence(extension.evidence.clone(), generation, ids, checkpoint)?;
            crate::new_typescript_compiler_module_envelope(
                repository,
                generation,
                provenance,
                source,
                &proof,
                &evidence.derivation,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE => {
            let binding = crate::decode_typescript_computed_key_binding_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_typescript_computed_key_binding_envelope(
                repository, generation, provenance, source, &binding,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE => {
            let expression = crate::decode_typescript_object_key_expression_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_typescript_object_key_expression_envelope(
                repository,
                generation,
                provenance,
                source,
                &expression,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE => {
            let spread = crate::decode_typescript_object_spread_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            crate::new_typescript_object_spread_envelope(
                repository, generation, provenance, source, &spread,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_property_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            proof.native_provenance = remap_id(proof.native_provenance, ids)?;
            proof.declaration = rebind_source(proof.declaration, generation);
            proof.declaration_name = rebind_source(proof.declaration_name, generation);
            proof.assignment_owner = proof
                .assignment_owner
                .map(|source| rebind_source(source, generation));
            for other in &mut proof.alternatives {
                ensure_projection_continues(checkpoint)?;
                other.declaration = rebind_source(other.declaration.clone(), generation);
                other.declaration_name = rebind_source(other.declaration_name.clone(), generation);
                other.export_site = other
                    .export_site
                    .take()
                    .map(|source| rebind_source(source, generation));
            }
            for profile in &mut proof.profiles {
                for witness in &mut profile.configuration_sources {
                    ensure_projection_continues(checkpoint)?;
                    *witness = rebind_source(witness.clone(), generation);
                }
            }
            let evidence =
                rebind_evidence(extension.evidence.clone(), generation, ids, checkpoint)?;
            crate::new_typescript_compiler_property_envelope(
                repository,
                generation,
                provenance,
                source,
                &proof,
                &evidence.derivation,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_JSX_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_jsx_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            proof.declaration = rebind_source(proof.declaration, generation);
            proof.declaration_name = rebind_source(proof.declaration_name, generation);
            for profile in &mut proof.profiles {
                for witness in &mut profile.configuration_sources {
                    ensure_projection_continues(checkpoint)?;
                    *witness = rebind_source(witness.clone(), generation);
                }
            }
            let evidence =
                rebind_evidence(extension.evidence.clone(), generation, ids, checkpoint)?;
            crate::new_typescript_compiler_jsx_envelope(
                repository,
                generation,
                provenance,
                source,
                &proof,
                &evidence.derivation,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_library_key_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            for profile in &mut proof.profiles {
                ensure_projection_continues(checkpoint)?;
                for witness in &mut profile.configuration_sources {
                    ensure_projection_continues(checkpoint)?;
                    *witness = rebind_source(witness.clone(), generation);
                }
            }
            let evidence =
                rebind_evidence(extension.evidence.clone(), generation, ids, checkpoint)?;
            crate::new_typescript_compiler_library_key_envelope(
                repository,
                generation,
                provenance,
                source,
                &proof,
                &evidence.derivation,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_local_key_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            for witness in [
                &mut proof.declaration,
                &mut proof.declaration_name,
                &mut proof.initializer,
                &mut proof.callee,
            ] {
                ensure_projection_continues(checkpoint)?;
                *witness = rebind_source(witness.clone(), generation);
            }
            for profile in &mut proof.profiles {
                ensure_projection_continues(checkpoint)?;
                for witness in &mut profile.configuration_sources {
                    ensure_projection_continues(checkpoint)?;
                    *witness = rebind_source(witness.clone(), generation);
                }
            }
            let evidence =
                rebind_evidence(extension.evidence.clone(), generation, ids, checkpoint)?;
            crate::new_typescript_compiler_local_key_envelope(
                repository,
                generation,
                provenance,
                source,
                &proof,
                &evidence.derivation,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        crate::TYPESCRIPT_COMPILER_KEY_NAMESPACE => {
            let mut proof = crate::decode_typescript_compiler_key_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            for witness in [
                &mut proof.import_statement,
                &mut proof.import_specifier,
                &mut proof.import_local_name,
                &mut proof.imported_name_span,
                &mut proof.declaration,
                &mut proof.declaration_name,
                &mut proof.unique_symbol_annotation,
            ] {
                ensure_projection_continues(checkpoint)?;
                *witness = rebind_source(witness.clone(), generation);
            }
            proof.module_proof = remap_id(proof.module_proof, ids)?;
            crate::new_typescript_compiler_key_envelope(
                repository, generation, provenance, source, &proof,
            )
            .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GROOVY_BINDING_NAMESPACE => {
            let evidence = decode_groovy_binding_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_groovy_binding_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        DQL_QUERY_NAMESPACE => {
            let query = decode_dql_query_envelope(&extension)
                .and_then(|query| query.rebind(generation))
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_dql_query_envelope(provenance, &query)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        CODEOWNERS_PROGRAM_NAMESPACE => {
            let program = decode_codeowners_program_envelope(&extension)
                .and_then(|program| program.rebind(generation))
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_codeowners_program_envelope(provenance, &program)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        GITIGNORE_PROGRAM_NAMESPACE => {
            let program = decode_gitignore_program_envelope(&extension)
                .and_then(|program| program.rebind(generation))
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_gitignore_program_envelope(provenance, &program)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        RDF_STATEMENT_NAMESPACE => {
            let statement = decode_rdf_statement_envelope(&extension)
                .and_then(|statement| statement.rebind(generation))
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_rdf_statement_envelope(provenance, &statement)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        RUST_DIRECT_CALL_NAMESPACE => {
            let evidence = decode_rust_direct_call_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_rust_direct_call_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        FSHARP_BINDING_NAMESPACE => {
            let evidence = decode_fsharp_binding_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_fsharp_binding_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        PERL_BINDING_NAMESPACE => {
            let evidence = decode_perl_binding_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_perl_binding_envelope(repository, generation, provenance, source, evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        FILE_IDENTITY_CLAIM_NAMESPACE => {
            let claim = decode_file_identity_claim_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_file_identity_claim_envelope(&claim, generation, provenance, source)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        SYMBOL_IDENTITY_CLAIM_NAMESPACE => {
            let claim =
                decode_symbol_identity_claim_envelope_with_checkpoint(&extension, &mut *checkpoint)
                    .map_err(|error| match error {
                        crate::IdentityClaimError::Interrupted => {
                            NormalizedRebindError::Interrupted
                        }
                        crate::IdentityClaimError::MalformedPayload
                        | crate::IdentityClaimError::NoncanonicalPayload
                        | crate::IdentityClaimError::UnsupportedEnvelope
                        | crate::IdentityClaimError::EnvelopeMismatch => {
                            NormalizedRebindError::IdentityRecipe
                        }
                    })?;
            new_symbol_identity_claim_envelope(&claim, generation, provenance, source)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        LEXICAL_EXTENSION_NAMESPACE => {
            if extension.version == LEXICAL_SUMMARY_BATCH_VERSION
                || extension.version == crate::LEXICAL_SIGNATURE_BATCH_VERSION
            {
                let signatures = extension.version == crate::LEXICAL_SIGNATURE_BATCH_VERSION;
                let children = if signatures {
                    crate::decode_lexical_signature_batch_envelope_with_checkpoint(
                        &extension,
                        &mut *checkpoint,
                    )
                } else {
                    decode_lexical_summary_batch_envelope(&extension)
                };
                ensure_projection_continues(checkpoint)?;
                let children = children.map_err(|_| NormalizedRebindError::IdentityRecipe)?;
                let rebound = children
                    .into_iter()
                    .map(|child| {
                        ensure_projection_continues(checkpoint)?;
                        let evidence = decode_lexical_evidence_envelope(&child)
                            .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
                        let subject = rebind_fact_ref(evidence.subject(), ids)?;
                        let evidence = rebind_lexical_evidence_subject(&evidence, subject)
                            .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
                        let source = child
                            .evidence
                            .source
                            .map(|source| rebind_source(source, generation))
                            .ok_or(NormalizedRebindError::IdentityRecipe)?;
                        new_lexical_evidence_envelope(
                            repository, generation, provenance, source, &evidence,
                        )
                        .map_err(|_| NormalizedRebindError::IdentityRecipe)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                return (if signatures {
                    crate::new_lexical_signature_batch_envelope(&rebound)
                } else {
                    new_lexical_summary_batch_envelope(&rebound)
                })
                .map_err(|_| NormalizedRebindError::IdentityRecipe);
            }
            let evidence = decode_lexical_evidence_envelope(&extension)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            let subject = rebind_fact_ref(evidence.subject(), ids)?;
            let evidence = rebind_lexical_evidence_subject(&evidence, subject)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)?;
            new_lexical_evidence_envelope(repository, generation, provenance, source, &evidence)
                .map_err(|_| NormalizedRebindError::IdentityRecipe)
        }
        _ => Err(NormalizedRebindError::UnsupportedExtension),
    }
}

fn rebind_file(
    mut record: FileRecord,
    generation: GenerationId,
    ids: &FactIdMap,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<FileRecord, NormalizedRebindError> {
    record.generation = generation;
    record.provenance = remap_id(record.provenance, ids)?;
    record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
    Ok(record)
}

fn rebind_entity(
    mut record: crate::EntityRecord,
    generation: GenerationId,
    ids: &FactIdMap,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<crate::EntityRecord, NormalizedRebindError> {
    record.generation = generation;
    record.provenance = remap_id(record.provenance, ids)?;
    record.evidence = rebind_evidence(record.evidence, generation, ids, checkpoint)?;
    Ok(record)
}

fn rebind_source(source: SourceRef, generation: GenerationId) -> SourceRef {
    SourceRef::new(
        source.repository(),
        generation,
        source.span(),
        source.content_hash(),
        source.line_hint(),
    )
}

fn rebind_evidence(
    mut evidence: FactEvidence,
    generation: GenerationId,
    ids: &FactIdMap,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<FactEvidence, NormalizedRebindError> {
    evidence.source = evidence
        .source
        .map(|source| rebind_source(source, generation));
    for reference in &mut evidence.derivation {
        ensure_projection_continues(checkpoint)?;
        *reference = rebind_fact_ref(*reference, ids)?;
    }
    ensure_projection_continues(checkpoint)?;
    evidence.derivation.sort_unstable();
    ensure_projection_continues(checkpoint)?;
    evidence.derivation.dedup();
    Ok(evidence)
}

fn rebind_fact_ref(reference: FactRef, ids: &FactIdMap) -> Result<FactRef, NormalizedRebindError> {
    match reference {
        FactRef::File(file) => Ok(FactRef::File(file)),
        FactRef::Entity(entity) => Ok(FactRef::Entity(entity)),
        FactRef::Fact(id) => remap_id(id, ids).map(FactRef::Fact),
    }
}

fn rebind_endpoint(
    endpoint: RelationEndpoint,
    ids: &FactIdMap,
) -> Result<RelationEndpoint, NormalizedRebindError> {
    match endpoint {
        RelationEndpoint::Occurrence(id) => remap_id(id, ids).map(RelationEndpoint::Occurrence),
        stable => Ok(stable),
    }
}

fn remap_id(id: FactId, ids: &FactIdMap) -> Result<FactId, NormalizedRebindError> {
    ids.get(id)
        .ok_or(NormalizedRebindError::ExternalFactReference)
}

fn collect_evidence_dependencies(
    evidence: &FactEvidence,
    target: &mut Vec<FactId>,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(), NormalizedRebindError> {
    collect_fact_ref_dependencies(&evidence.derivation, target, checkpoint)
}

fn collect_fact_ref_dependencies(
    references: &[FactRef],
    target: &mut Vec<FactId>,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(), NormalizedRebindError> {
    for reference in references {
        ensure_projection_continues(checkpoint)?;
        collect_fact_ref_dependency(*reference, target);
    }
    Ok(())
}

fn collect_fact_ref_dependency(reference: FactRef, target: &mut Vec<FactId>) {
    if let FactRef::Fact(id) = reference {
        target.push(id);
    }
}

fn collect_endpoint_dependency(endpoint: RelationEndpoint, target: &mut Vec<FactId>) {
    if let RelationEndpoint::Occurrence(id) = endpoint {
        target.push(id);
    }
}

fn ensure_projection_continues(
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(), NormalizedRebindError> {
    if checkpoint() {
        Ok(())
    } else {
        Err(NormalizedRebindError::Interrupted)
    }
}

#[cfg(test)]
mod tests {
    mod rdf_digest;
    use super::*;
    use crate::{
        ContainerRef, EntityKind, FileIdentityClaim, IrDocument, LEXICAL_EXTENSION_NAMESPACE,
        LexicalEvidenceFormat, LexicalEvidenceKind, LexicalEvidenceV1, SymbolIdentityClaim,
        decode_symbol_identity_claim_envelope, validate_ir_document,
    };

    #[test]
    fn record_hash_is_independent_of_serializer_write_boundaries() {
        let payload = (0..(3 * RECORD_HASH_BUFFER_BYTES + 17))
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect::<Vec<_>>();
        let mut expected = blake3::Hasher::new_derive_key("rootlight.ir.logical.record/1");
        expected.update(&payload);
        for chunk_size in [1, 17, RECORD_HASH_BUFFER_BYTES, payload.len()] {
            let mut record = RecordHasher {
                hasher: blake3::Hasher::new_derive_key("rootlight.ir.logical.record/1"),
                bytes: 0,
                pending: [0; RECORD_HASH_BUFFER_BYTES],
                pending_len: 0,
            };
            for chunk in payload.chunks(chunk_size) {
                std::io::Write::write_all(&mut record, chunk).unwrap();
            }
            assert_eq!(record.bytes, u64::try_from(payload.len()).unwrap());
            assert_eq!(record.finish(), expected.finalize());
        }
    }

    #[test]
    fn paired_projection_records_match_independent_json_digest() {
        let contexts = [
            "rootlight.ir.logical.complete/1",
            "rootlight.ir.logical.coverage/1",
        ];
        for length in [0, 17, 4_095, 4_096, 12_305] {
            let value = ("\u{03bb}\u{1f600}\n\"\\", "x".repeat(length));
            let encoded = serde_json::to_vec(&value).unwrap();
            let mut record = blake3::Hasher::new_derive_key("rootlight.ir.logical.record/1");
            record.update(&encoded);
            let expected = contexts.map(|context| {
                let mut hasher = blake3::Hasher::new_derive_key(context);
                hasher.update(&[8]);
                hasher.update(&1_u64.to_be_bytes());
                hasher.update(&u64::try_from(encoded.len()).unwrap().to_be_bytes());
                hasher.update(record.finalize().as_bytes());
                ContentHash::from_bytes(*hasher.finalize().as_bytes())
            });
            let [mut complete, mut coverage] = contexts.map(ProjectionHasher::new);
            complete.category(8, 1).unwrap();
            coverage.category(8, 1).unwrap();
            complete
                .record_with_secondary(&mut coverage, &value, &mut || true)
                .unwrap();
            assert_eq!([complete.finish(), coverage.finish()], expected);
        }
    }

    #[test]
    fn paired_projection_records_serialize_once_and_preserve_interruption() {
        struct Counted<'a>(&'a std::cell::Cell<usize>);

        impl Serialize for Counted<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.set(self.0.get() + 1);
                serializer.serialize_str("same authored record")
            }
        }

        let calls = std::cell::Cell::new(0);
        let mut complete = ProjectionHasher::new("rootlight.ir.logical.complete/1");
        let mut coverage = ProjectionHasher::new("rootlight.ir.logical.coverage/1");
        complete
            .record_with_secondary(&mut coverage, &Counted(&calls), &mut || true)
            .unwrap();
        assert_eq!(calls.get(), 1);

        let mut untouched = ProjectionHasher::new("rootlight.ir.logical.coverage/1");
        let before = untouched.hasher.finalize();
        let mut primary_expected = ProjectionHasher {
            hasher: complete.hasher.clone(),
        };
        primary_expected.record(&"interrupted").unwrap();
        assert_eq!(
            complete.record_with_secondary(&mut untouched, &"interrupted", &mut || false),
            Err(NormalizedRebindError::Interrupted)
        );
        assert_eq!(untouched.hasher.finalize(), before);
        assert_eq!(complete.finish(), primary_expected.finish());
    }

    #[test]
    fn paired_projection_serialization_error_publishes_no_digest() {
        struct Incomplete;

        impl Serialize for Incomplete {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let _ = serializer.serialize_str("a prefix was already written")?;
                Err(serde::ser::Error::custom("record serialization failed"))
            }
        }

        let mut complete = ProjectionHasher::new("rootlight.ir.logical.complete/1");
        let mut coverage = ProjectionHasher::new("rootlight.ir.logical.coverage/1");
        let expected = [complete.hasher.finalize(), coverage.hasher.finalize()];
        let mut checkpoint_called = false;
        assert_eq!(
            complete.record_with_secondary(&mut coverage, &Incomplete, &mut || {
                checkpoint_called = true;
                true
            }),
            Err(NormalizedRebindError::IdentityRecipe)
        );
        assert_eq!(
            [complete.hasher.finalize(), coverage.hasher.finalize()],
            expected
        );
        assert!(!checkpoint_called);
    }

    #[test]
    #[ignore = "manual release cost observation without a timing threshold"]
    fn profile_paired_projection_records() {
        let value = ("\u{03bb}\u{1f600}\n\"\\".repeat(128), "x".repeat(3_072));
        for sample in 0..3 {
            let mut complete = ProjectionHasher::new("rootlight.ir.logical.complete/1");
            let mut coverage = ProjectionHasher::new("rootlight.ir.logical.coverage/1");
            let started = std::time::Instant::now();
            for _ in 0..10_000 {
                complete
                    .record_with_secondary(&mut coverage, std::hint::black_box(&value), &mut || {
                        true
                    })
                    .unwrap();
            }
            let elapsed = started.elapsed().as_micros();
            println!(
                "pair_profile sample={sample} records=10000 micros={elapsed} complete={} coverage={}",
                complete.finish(),
                coverage.finish()
            );
        }
    }

    fn fixture_with_lexical_extension() -> NormalizedIrDocument {
        let decoded = crate::decode_ir_document(
            include_bytes!("../../../tests/fixtures/compatibility/ir/1.1/document.json"),
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("normalized fixture decodes");
        let IrDocument::NormalizedV1_1(mut document) = decoded else {
            panic!("fixture uses normalized IR");
        };
        document.extensions.clear();
        let occurrence = document
            .occurrences
            .first()
            .expect("fixture contains an occurrence");
        let evidence = LexicalEvidenceV1::from_complete_text(
            LexicalEvidenceKind::Signature,
            FactRef::Fact(occurrence.id),
            LexicalEvidenceFormat::SourceText,
            "fn fixture(value: usize) -> usize",
        )
        .expect("lexical evidence builds");
        let source = occurrence.source.clone();
        document.extensions.push(
            new_lexical_evidence_envelope(
                document.repository,
                document.generation,
                occurrence.provenance,
                source,
                &evidence,
            )
            .expect("lexical envelope builds"),
        );
        canonical_preserving_extensions(
            document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("fixture canonicalizes")
    }

    #[test]
    fn fact_dependency_scratch_clears_prior_edges_and_retains_capacity() {
        let document = fixture_with_lexical_extension();
        let occurrence = &document.occurrences[0];
        let mut dependencies = Vec::new();
        FactNodeRef::Occurrence(occurrence)
            .dependencies(&mut dependencies, &mut || true)
            .expect("occurrence dependencies build");
        assert!(dependencies.contains(&occurrence.provenance));
        let capacity = dependencies.capacity();

        let mut provenance = document.provenance[0].clone();
        provenance.derivation_parents.clear();
        FactNodeRef::Provenance(&provenance)
            .dependencies(&mut dependencies, &mut || true)
            .expect("empty provenance dependencies build");
        assert!(dependencies.is_empty());
        assert_eq!(dependencies.capacity(), capacity);

        FactNodeRef::Extension(&document.extensions[0])
            .dependencies(&mut dependencies, &mut || true)
            .expect("extension dependencies build");
        assert!(dependencies.contains(&occurrence.id));
        assert!(dependencies.windows(2).all(|pair| pair[0] < pair[1]));
    }

    fn fact_ids(document: &NormalizedIrDocument) -> BTreeSet<FactId> {
        document
            .occurrences
            .iter()
            .map(|record| record.id)
            .chain(document.relations.iter().map(|record| record.id))
            .chain(document.provenance.iter().map(|record| record.id))
            .chain(document.source_mappings.iter().map(|record| record.id))
            .chain(document.coverage_records.iter().map(|record| record.id))
            .chain(document.skipped_regions.iter().map(|record| record.id))
            .chain(document.diagnostics.iter().map(|record| record.id))
            .chain(document.extensions.iter().map(|record| record.id))
            .collect()
    }

    fn fixture_with_identity_extensions()
    -> (NormalizedIrDocument, FileIdentityClaim, SymbolIdentityClaim) {
        let fixture = fixture_with_lexical_extension();
        let repository = fixture.repository;
        let generation = fixture.generation;
        let template_file = fixture.files[0].clone();
        let mut file_claim = FileIdentityClaim {
            file: rootlight_ids::FileId::from_bytes([0; 20]),
            repository,
            path: "src/identity.rs".to_owned(),
            path_identity: b"src/identity.rs".to_vec(),
            content_hash: template_file.content_hash,
            byte_length: template_file.byte_length,
        };
        file_claim.file = file_claim.derived_file();
        let source = SourceRef::new(
            repository,
            generation,
            crate::SourceSpan::new(file_claim.file, 0, file_claim.byte_length)
                .expect("identity source span builds"),
            file_claim.content_hash,
            None,
        );
        let mut provenance = fixture.provenance[0].clone();
        provenance.generation = generation;
        provenance.input_sources = vec![source.clone()];
        provenance.evidence_sources = vec![source.clone()];
        provenance.derivation_parents.clear();
        provenance.id =
            derive_provenance_record_id(&provenance).expect("identity provenance derives");

        let mut file = template_file;
        file.id = file_claim.file;
        file.path = file_claim.path.clone();
        file.provenance = provenance.id;
        file.evidence = FactEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        };
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.provenance.push(provenance);
        document.files.push(file);
        document.extensions.push(
            new_file_identity_claim_envelope(
                &file_claim,
                generation,
                document.provenance[0].id,
                source.clone(),
            )
            .expect("file identity envelope builds"),
        );

        let mut container_identity = vec![0];
        container_identity.extend_from_slice(file_claim.file.as_bytes());
        let symbol_claim = SymbolIdentityClaim {
            symbol: rootlight_ids::SymbolId::from_bytes([0; 20]),
            repository,
            language: "rust".to_owned(),
            kind: EntityKind::Function,
            container: Some(ContainerRef::File(file_claim.file)),
            container_identity,
            declared_identity: "rebound_fixture".to_owned(),
            signature_discriminator: b"fn rebound_fixture()".to_vec(),
            build_context_discriminator: b"rebind-test-context".to_vec(),
        };
        let symbol_claim = SymbolIdentityClaim {
            symbol: symbol_claim.derived_symbol(),
            ..symbol_claim
        };
        let mut entity = fixture.entities[0].clone();
        entity.id = symbol_claim.symbol;
        entity.generation = generation;
        entity.canonical_name = symbol_claim.declared_identity.clone();
        entity.display_name = symbol_claim.declared_identity.clone();
        entity.qualified_name = format!("crate::{}", symbol_claim.declared_identity);
        entity.container = symbol_claim.container;
        entity.provenance = document.provenance[0].id;
        entity.evidence = FactEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        };
        document.entities.push(entity);
        document.extensions.push(
            new_symbol_identity_claim_envelope(
                &symbol_claim,
                generation,
                document.provenance[0].id,
                source,
            )
            .expect("symbol identity envelope builds"),
        );

        let document = canonical_preserving_extensions(
            document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("identity fixture canonicalizes");
        (document, file_claim, symbol_claim)
    }

    fn reverse_generation_neutral_fact_producer_order(document: &mut NormalizedIrDocument) {
        document.files.reverse();
        document.entities.reverse();
        document.occurrences.reverse();
        document.relations.reverse();
        document.provenance.reverse();
        document.source_mappings.reverse();
        document.coverage_records.reverse();
        document.skipped_regions.reverse();
        document.diagnostics.reverse();
        document.extensions.reverse();
        for record in &mut document.provenance {
            record.input_sources.reverse();
            record.evidence_sources.reverse();
            record.derivation_parents.reverse();
        }
    }

    #[test]
    fn generation_neutral_fact_index_matches_materialized_mapping_without_mutation() {
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let mut exercised = [false; 8];
        for mut document in [
            fixture_with_lexical_extension(),
            fixture_with_identity_extensions().0,
        ] {
            reverse_generation_neutral_fact_producer_order(&mut document);
            document.provenance.push(document.provenance[0].clone());
            let before = document.clone();
            let index = GenerationNeutralFactIdIndex::new(&document, &limits, &support, || true)
                .expect("noncanonical producer order builds an index");
            let materialized =
                CanonicalGenerationNeutralDocument::new(&document, &limits, &support)
                    .expect("materialized neutral mapping builds");
            let neutral_ids = fact_ids(&materialized.document);
            for original in fact_ids(&document) {
                let neutral = index.get(original).expect("every source fact is mapped");
                assert_eq!(Some(neutral), materialized.rebind_fact_id(original));
                assert!(neutral_ids.contains(&neutral));
            }
            assert_eq!(document, before);
            assert_eq!(index.get(FactId::from_bytes([255; 20])), None);
            for (seen, count) in exercised.iter_mut().zip([
                document.occurrences.len(),
                document.relations.len(),
                document.provenance.len(),
                document.source_mappings.len(),
                document.coverage_records.len(),
                document.skipped_regions.len(),
                document.diagnostics.len(),
                document.extensions.len(),
            ]) {
                *seen |= count != 0;
            }
        }
        assert!(exercised.into_iter().all(|seen| seen));
    }

    #[test]
    fn generation_neutral_fact_index_survives_actual_generation_and_order_flip() {
        let (original, _, _) = fixture_with_identity_extensions();
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let original_index =
            GenerationNeutralFactIdIndex::new(&original, &limits, &support, || true).unwrap();
        let original_order: Vec<_> = original
            .extensions
            .iter()
            .map(|record| original_index.get(record.id).unwrap())
            .collect();
        let mut flipped = None;
        for discriminator in 1..=u8::MAX {
            let generation = GenerationId::from_bytes([discriminator; 20]);
            if generation == original.generation {
                continue;
            }
            let (candidate, rebound_ids) =
                rebind_document_with_map(original.clone(), generation, &limits, &support).unwrap();
            let index =
                GenerationNeutralFactIdIndex::new(&candidate, &limits, &support, || true).unwrap();
            let order: Vec<_> = candidate
                .extensions
                .iter()
                .map(|record| index.get(record.id).unwrap())
                .collect();
            if order != original_order {
                flipped = Some((candidate, rebound_ids));
                break;
            }
        }
        let (mut flipped, rebound_ids) = flipped.expect("actual generation-owned order flips");
        reverse_generation_neutral_fact_producer_order(&mut flipped);
        let before = flipped.clone();
        let index =
            GenerationNeutralFactIdIndex::new(&flipped, &limits, &support, || true).unwrap();
        for original_id in fact_ids(&original) {
            let rebound_id = rebound_ids.get(original_id).unwrap();
            assert_ne!(original_id, rebound_id);
            assert_eq!(index.get(rebound_id), original_index.get(original_id));
        }
        assert_eq!(flipped, before);
    }

    #[test]
    fn generation_neutral_fact_index_preserves_distinct_equal_neutral_identities() {
        let mut document = fixture_with_lexical_extension();
        let original = document.provenance[0].id;
        let mut equivalent = document.provenance[0].clone();
        equivalent.id = FactId::from_bytes([254; 20]);
        assert!(!fact_ids(&document).contains(&equivalent.id));
        let distinct = equivalent.id;
        document.provenance.push(equivalent);
        let before = document.clone();
        let index = GenerationNeutralFactIdIndex::new(
            &document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .unwrap();
        assert_ne!(original, distinct);
        assert!(index.get(original).is_some());
        assert_eq!(index.get(original), index.get(distinct));
        assert_eq!(document, before);
    }

    #[test]
    fn generation_neutral_fact_index_rejects_invalid_missing_and_cyclic_facts() {
        let original = fixture_with_lexical_extension();
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let mut invalid = original.clone();
        invalid.files[0].byte_length = 0;
        let mut missing = original.clone();
        missing.occurrences[0].provenance = FactId::from_bytes([253; 20]);
        assert!(!fact_ids(&original).contains(&missing.occurrences[0].provenance));
        for document in [invalid, missing] {
            let before = document.clone();
            assert!(matches!(
                GenerationNeutralFactIdIndex::new(&document, &limits, &support, || true),
                Err(NormalizedRebindError::InvalidDocument)
            ));
            assert_eq!(document, before);
        }
        let mut cyclic = original;
        let occurrence = cyclic.occurrences[0].id;
        let relation = cyclic.relations[0].id;
        cyclic.occurrences[0]
            .evidence
            .derivation
            .push(FactRef::Fact(relation));
        cyclic.relations[0]
            .evidence
            .derivation
            .push(FactRef::Fact(occurrence));
        let before = cyclic.clone();
        assert!(matches!(
            GenerationNeutralFactIdIndex::new(&cyclic, &limits, &support, || true),
            Err(NormalizedRebindError::CyclicFactReferences)
        ));
        assert_eq!(cyclic, before);
    }

    #[test]
    fn generation_neutral_fact_index_admits_limits_before_deduplication() {
        let mut document = fixture_with_lexical_extension();
        let original_provenance_count = document.provenance.len();
        document.provenance.push(document.provenance[0].clone());
        let before = document.clone();
        for limits in [
            IrLimits {
                max_provenance_records: original_provenance_count,
                ..IrLimits::default()
            },
            IrLimits {
                max_total_records: 0,
                ..IrLimits::default()
            },
        ] {
            let mut checkpoints = 0;
            assert!(matches!(
                GenerationNeutralFactIdIndex::new(
                    &document,
                    &limits,
                    &ExtensionSupport::default(),
                    || {
                        checkpoints += 1;
                        true
                    },
                ),
                Err(NormalizedRebindError::InvalidDocument)
            ));
            assert_eq!(checkpoints, 1);
            assert_eq!(document, before);
        }
    }

    #[test]
    fn generation_neutral_fact_index_preserves_opaque_and_malformed_extension_failures() {
        let limits = IrLimits::default();
        let mut opaque = fixture_with_lexical_extension();
        opaque.extensions[0].namespace = "dev.rootlight.opaque".to_owned();
        let mut malformed = fixture_with_identity_extensions().0;
        malformed
            .extensions
            .iter_mut()
            .find(|envelope| envelope.namespace == FILE_IDENTITY_CLAIM_NAMESPACE)
            .expect("file identity claim exists")
            .payload
            .clear();
        for policy in [
            UnknownNoncriticalExtensionPolicy::Preserve,
            UnknownNoncriticalExtensionPolicy::Skip,
        ] {
            let support = ExtensionSupport {
                unknown_noncritical: policy,
                ..ExtensionSupport::default()
            };
            assert!(matches!(
                GenerationNeutralFactIdIndex::new(&opaque, &limits, &support, || true),
                Err(NormalizedRebindError::UnsupportedExtension)
            ));
            let result = GenerationNeutralFactIdIndex::new(&malformed, &limits, &support, || true);
            assert!(
                matches!(&result, Err(NormalizedRebindError::IdentityRecipe)),
                "malformed file identity claim: {result:?}"
            );
        }
    }

    #[test]
    fn generation_neutral_fact_index_checks_interruption_before_and_through_reconstruction() {
        let document = fixture_with_lexical_extension();
        let before = document.clone();
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let mut total = 0;
        GenerationNeutralFactIdIndex::new(&document, &limits, &support, || {
            total += 1;
            true
        })
        .unwrap();
        assert!(total > fact_ids(&document).len());
        for stop_at in [1, 2, total / 2, total] {
            let mut checkpoints = 0;
            assert!(matches!(
                GenerationNeutralFactIdIndex::new(&document, &limits, &support, || {
                    checkpoints += 1;
                    checkpoints < stop_at
                }),
                Err(NormalizedRebindError::Interrupted)
            ));
            assert_eq!(checkpoints, stop_at);
            assert_eq!(document, before);
        }
    }

    fn assert_evidence_rebound(
        evidence: &FactEvidence,
        generation: GenerationId,
        current_ids: &BTreeSet<FactId>,
        previous_ids: &BTreeSet<FactId>,
    ) {
        if let Some(source) = &evidence.source {
            assert_eq!(source.generation(), generation);
        }
        for reference in &evidence.derivation {
            if let FactRef::Fact(id) = reference {
                assert!(current_ids.contains(id));
                assert!(!previous_ids.contains(id));
            }
        }
    }

    #[test]
    fn perl_binding_evidence_rebinds_without_hidden_occurrence_identities() {
        use crate::{PerlBinding, PerlBindingEvidence, PerlCallableStorage};
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let source = file.evidence.source.clone().unwrap();
        let storage = PerlCallableStorage {
            package: rootlight_ids::content_hash(b"Harbor"),
            name: rootlight_ids::content_hash(b"value"),
        };
        let bindings = [
            PerlBinding::ModuleContext,
            PerlBinding::Definition {
                storage,
                symbol: document.entities[0].id,
            },
            PerlBinding::Call { storage },
            PerlBinding::Write { storage },
            PerlBinding::DynamicWrite,
            PerlBinding::ModuleLoad {
                package: storage.package,
            },
        ];
        for binding in bindings {
            document.extensions.push(
                new_perl_binding_envelope(
                    document.repository,
                    document.generation,
                    file.provenance,
                    source.clone(),
                    PerlBindingEvidence::new(source.span(), binding),
                )
                .unwrap(),
            );
        }
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let next = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(next, &limits, &support).unwrap();
        assert_eq!(rebound.extensions.len(), bindings.len());
        for envelope in &rebound.extensions {
            let evidence = decode_perl_binding_envelope(envelope).unwrap();
            assert_eq!(evidence.module(), source.span());
            assert!(bindings.contains(&evidence.binding()));
            assert_eq!(envelope.generation, next);
            assert_eq!(
                envelope.evidence.source.as_ref().unwrap().generation(),
                next
            );
            assert!(
                !document
                    .extensions
                    .iter()
                    .any(|original| original.id == envelope.id)
            );
        }
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn fsharp_binding_evidence_rebinds_without_hidden_occurrence_identities() {
        use crate::{FSharpBinding, FSharpBindingEvidence};
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let source = file.evidence.source.clone().unwrap();
        let path = vec![
            rootlight_ids::content_hash(b"Library"),
            rootlight_ids::content_hash(b"carry"),
        ];
        let bindings = [
            FSharpBinding::Context,
            FSharpBinding::Export {
                path: path.clone(),
                symbol: document.entities[0].id,
                slots: Some(1),
            },
            FSharpBinding::SignatureValue {
                path: path.clone(),
                symbol: document.entities[0].id,
            },
            FSharpBinding::SignatureType {
                path: vec![path[0], rootlight_ids::content_hash(b"Data")],
                symbol: document.entities[0].id,
            },
            FSharpBinding::SignatureAlias {
                path: vec![path[0], rootlight_ids::content_hash(b"Alias")],
                symbol: document.entities[0].id,
            },
            FSharpBinding::Reference { path: path.clone() },
            FSharpBinding::Call {
                path: path.clone(),
                slots: 1,
            },
            FSharpBinding::ImportContext {
                containers: vec![source.span()],
                opens: vec![source.span()],
            },
            FSharpBinding::Container {
                path: vec![path[0]],
                roots: vec![path[1]],
            },
            FSharpBinding::Open {
                path: vec![path[0]],
                owner: source.span(),
            },
            FSharpBinding::ImportedReference { path: path.clone() },
            FSharpBinding::OpenedReference { name: path[1] },
            FSharpBinding::OpenedCall {
                name: path[1],
                slots: 1,
            },
            FSharpBinding::ImportedCall { path, slots: 1 },
        ];
        for binding in &bindings {
            document.extensions.push(
                new_fsharp_binding_envelope(
                    document.repository,
                    document.generation,
                    file.provenance,
                    source.clone(),
                    FSharpBindingEvidence::new(source.span(), binding.clone()),
                )
                .unwrap(),
            );
        }
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let canonical =
            canonical_preserving_extensions(document.clone(), &limits, &support).unwrap();
        for original in &document.extensions {
            assert!(canonical.extensions.contains(original));
        }
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let next = GenerationId::from_bytes([88; 20]);
        let rebound = chunk.rebind(next, &limits, &support).unwrap();
        assert_eq!(rebound.extensions.len(), bindings.len());
        for envelope in &rebound.extensions {
            let evidence = decode_fsharp_binding_envelope(envelope).unwrap();
            assert_eq!(evidence.scope(), source.span());
            assert!(bindings.contains(evidence.binding()));
            let original = document
                .extensions
                .iter()
                .find(|original| {
                    decode_fsharp_binding_envelope(original).unwrap().binding()
                        == evidence.binding()
                })
                .unwrap();
            assert_eq!(envelope.version, original.version);
            assert_eq!(envelope.payload, original.payload);
            assert_eq!(envelope.evidence.derivation, original.evidence.derivation);
            assert_eq!(envelope.generation, next);
            assert_eq!(
                envelope.evidence.source.as_ref().unwrap().generation(),
                next
            );
            assert!(
                !document
                    .extensions
                    .iter()
                    .any(|original| original.id == envelope.id)
            );
        }
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn fsharp_project_order_survives_canonicalization_and_generation_rebinding() {
        use crate::{FSharpBinding, FSharpBindingEvidence};
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let project = document.files[0].clone();
        let first = FileId::from_bytes([9; 20]);
        let second = FileId::from_bytes([8; 20]);
        for (id, path) in [(first, "First.fs"), (second, "Second.fs")] {
            let mut file = project.clone();
            file.id = id;
            file.path = path.to_owned();
            file.evidence.source = Some(SourceRef::new(
                document.repository,
                document.generation,
                crate::SourceSpan::new(id, 0, file.byte_length).unwrap(),
                file.content_hash,
                None,
            ));
            document.files.push(file);
        }
        let source = project.evidence.source.clone().unwrap();
        let binding = FSharpBinding::Project {
            members: vec![first, second],
        };
        let original = new_fsharp_binding_envelope(
            document.repository,
            document.generation,
            project.provenance,
            source.clone(),
            FSharpBindingEvidence::new(source.span(), binding.clone()),
        )
        .unwrap();
        document.extensions.push(original.clone());
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let canonical = canonical_preserving_extensions(document, &limits, &support).unwrap();
        assert_eq!(canonical.extensions, vec![original.clone()]);
        assert_eq!(
            decode_fsharp_binding_envelope(&canonical.extensions[0])
                .unwrap()
                .binding(),
            &binding
        );
        let next = GenerationId::from_bytes([88; 20]);
        let rebound = rebind_document(canonical, next, &limits, &support).unwrap();
        let envelope = &rebound.extensions[0];
        let evidence = decode_fsharp_binding_envelope(envelope).unwrap();
        assert_eq!(evidence.binding(), &binding);
        assert_eq!(evidence.scope(), source.span());
        assert_eq!(envelope.evidence.derivation, original.evidence.derivation);
        assert_eq!(envelope.generation, next);
        assert_eq!(
            envelope.evidence.source.as_ref().unwrap().generation(),
            next
        );
        assert_ne!(envelope.id, original.id);
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn chunk_digest_is_generation_independent() {
        let first = fixture_with_lexical_extension();
        let first_chunk = CanonicalNormalizedFileChunk::new(
            &first,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("first chunk builds");
        let second_generation = GenerationId::from_bytes([91; 20]);
        let second = first_chunk
            .rebind(
                second_generation,
                &IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .expect("chunk rebinds");
        let second_chunk = CanonicalNormalizedFileChunk::new(
            &second,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("successor chunk builds");

        assert_ne!(first.generation, second.generation);
        assert_eq!(first_chunk.file(), second_chunk.file());
        assert_eq!(first_chunk.digest(), second_chunk.digest());
        assert_eq!(first_chunk.encoded_bytes(), second_chunk.encoded_bytes());
    }

    #[test]
    fn chunk_checkpoints_preserve_digest_and_stop_identity_work() {
        let document = fixture_with_lexical_extension();
        let limits = IrLimits::default();
        let extensions = ExtensionSupport::default();
        let expected = CanonicalNormalizedFileChunk::new(&document, &limits, &extensions).unwrap();
        let calls = std::cell::Cell::new(0_usize);
        let chunk = CanonicalNormalizedFileChunk::new_with_checkpoint(
            &document,
            &limits,
            &extensions,
            || {
                calls.set(calls.get() + 1);
                true
            },
        )
        .unwrap();
        assert_eq!(chunk, expected);
        for allowance in [0, calls.get() / 2, calls.get() - 1] {
            let mut remaining = allowance;
            assert_eq!(
                CanonicalNormalizedFileChunk::new_with_checkpoint(
                    &document,
                    &limits,
                    &extensions,
                    || {
                        let proceed = remaining > 0;
                        remaining = remaining.saturating_sub(1);
                        proceed
                    },
                ),
                Err(NormalizedRebindError::Interrupted),
            );
        }
        let generation = GenerationId::from_bytes([91; 20]);
        calls.set(0);
        let rebound = chunk
            .rebind_with_checkpoint(generation, &limits, &extensions, || {
                calls.set(calls.get() + 1);
                true
            })
            .unwrap();
        assert_eq!(
            rebound,
            chunk.rebind(generation, &limits, &extensions).unwrap()
        );
        for allowance in [0, calls.get() / 2, calls.get() - 1] {
            let mut remaining = allowance;
            assert_eq!(
                chunk.rebind_with_checkpoint(generation, &limits, &extensions, || {
                    let proceed = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    proceed
                }),
                Err(NormalizedRebindError::Interrupted),
            );
        }
        let file = chunk.file();
        let digest = chunk.digest();
        let neutral = chunk.into_document();
        assert_eq!(neutral.generation, GENERATION_NEUTRAL_ID);
        let reconstructed =
            CanonicalNormalizedFileChunk::new(&neutral, &limits, &extensions).unwrap();
        assert_eq!(reconstructed.file(), file);
        assert_eq!(reconstructed.digest(), digest);
    }

    #[test]
    fn chunk_json_writer_checks_between_bounded_output_chunks() {
        use std::io::Write;

        let mut remaining = 1_usize;
        let mut checkpoint = || {
            let proceed = remaining > 0;
            remaining = remaining.saturating_sub(1);
            proceed
        };
        let mut writer = ChunkJsonWriter {
            encoded: Vec::new(),
            checkpoint: &mut checkpoint,
            failure: None,
        };
        assert!(
            writer
                .write_all(&vec![b'x'; 2 * RECORD_HASH_BUFFER_BYTES])
                .is_err()
        );
        assert_eq!(writer.encoded.len(), RECORD_HASH_BUFFER_BYTES);
        assert_eq!(writer.failure, Some(NormalizedRebindError::Interrupted));
    }

    #[test]
    fn gitignore_program_rebind_dispatch_preserves_order_and_source_ownership() {
        let text = "cache/\n!cache/keep\ncache/\n";
        let repository = rootlight_ids::RepositoryId::from_bytes([61; 16]);
        let generation = GenerationId::from_bytes([62; 20]);
        let file = FileId::from_bytes([63; 20]);
        let owner = crate::SourceSpan::new(file, 0, text.len().try_into().unwrap()).unwrap();
        let source = SourceRef::new(
            repository,
            generation,
            owner,
            rootlight_ids::content_hash(text.as_bytes()),
            None,
        );
        let lines = [(0, 6), (7, 18), (19, 25)]
            .map(|(start, end)| crate::SourceSpan::new(file, start, end).unwrap())
            .to_vec();
        let program = crate::GitignoreProgram::from_evidence(source, text, lines).unwrap();
        let provenance = FactId::from_bytes([64; 20]);
        let envelope = new_gitignore_program_envelope(provenance, &program).unwrap();
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.extensions.push(envelope.clone());
        require_supported_extensions_with_checkpoint(&document, &mut || true).unwrap();
        let next_provenance = FactId::from_bytes([65; 20]);
        let ids = FactIdMap {
            entries: vec![(provenance, Some(next_provenance))],
        };
        let next_generation = GenerationId::from_bytes([66; 20]);
        let rebound = rebind_extension(
            envelope.clone(),
            repository,
            next_generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let decoded = decode_gitignore_program_envelope(&rebound).unwrap();
        assert_eq!(decoded.rules(), program.rules());
        assert_eq!(decoded.text(), text);
        assert_eq!(decoded.source().generation(), next_generation);
        assert_eq!(rebound.provenance, next_provenance);
        assert_ne!(rebound.id, envelope.id);
        let neutral = rebind_extension(
            envelope,
            repository,
            GENERATION_NEUTRAL_ID,
            &ids,
            &mut || true,
        )
        .unwrap();
        let same_ids = FactIdMap {
            entries: vec![(next_provenance, Some(next_provenance))],
        };
        assert_eq!(
            neutral,
            rebind_extension(
                rebound,
                repository,
                GENERATION_NEUTRAL_ID,
                &same_ids,
                &mut || true
            )
            .unwrap()
        );
    }

    #[test]
    fn rdf_nquads_rebind_preserves_format_graph_roles_and_neutral_identity() {
        for graph in [None, Some("<g:>"), Some("_:a")] {
            let mut document = fixture_with_lexical_extension();
            document.extensions.clear();
            let file = &document.files[0];
            let text = format!("_:a<p:>_:a {}.", graph.unwrap_or(""));
            let source = SourceRef::new(
                document.repository,
                document.generation,
                crate::SourceSpan::new(file.id, 0, u64::try_from(text.len()).unwrap()).unwrap(),
                file.content_hash,
                None,
            );
            let spans = [(0, 3), (3, 7), (7, 10)]
                .map(|(start, end)| crate::SourceSpan::new(file.id, start, end).unwrap());
            let graph_span = graph.map(|graph| {
                crate::SourceSpan::new(file.id, 11, 11 + u64::try_from(graph.len()).unwrap())
                    .unwrap()
            });
            let original =
                crate::RdfStatement::from_nquads(source, &text, spans, graph_span).unwrap();
            document
                .extensions
                .push(new_rdf_statement_envelope(file.provenance, &original).unwrap());
            let limits = IrLimits::default();
            let support = ExtensionSupport::default();
            let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([87; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let envelope = &rebound.extensions[0];
            let decoded = decode_rdf_statement_envelope(envelope).unwrap();
            assert_eq!(envelope.version, "2");
            assert_ne!(envelope.id, document.extensions[0].id);
            assert_eq!(decoded.format(), crate::RdfStatementFormat::NQuads);
            assert_eq!(decoded.source_text(), text);
            assert_eq!(decoded.source().generation(), generation);
            assert_eq!(decoded.graph().is_some(), graph.is_some());
            for term in [decoded.subject(), decoded.predicate(), decoded.object()]
                .into_iter()
                .chain(decoded.graph())
            {
                assert_eq!(term.source().generation(), generation);
                assert_eq!(term.source().repository(), original.source().repository());
                assert_eq!(
                    term.source().content_hash(),
                    original.source().content_hash()
                );
            }
            if let Some(graph) = decoded.graph() {
                assert_eq!(
                    graph.source().span(),
                    original.graph().unwrap().source().span()
                );
                if graph.kind() == crate::RdfTermKind::BlankNode {
                    assert!(graph.same_blank_node(decoded.object()));
                    assert!(!graph.same_blank_node(original.object()));
                }
            }
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            assert_eq!(
                chunk.rebind(generation, &limits, &support).unwrap(),
                rebound
            );
        }
    }

    #[test]
    fn dgraph_rebind_preserves_native_bytes_spelling_and_neutral_identity() {
        for object in ["<0x01>", "\"v\\xFF\""] {
            let mut document = fixture_with_lexical_extension();
            document.extensions.clear();
            let file = &document.files[0];
            let text = format!("<alice><status>{object}.");
            let source = SourceRef::new(
                document.repository,
                document.generation,
                crate::SourceSpan::new(file.id, 0, u64::try_from(text.len()).unwrap()).unwrap(),
                file.content_hash,
                None,
            );
            let spans = [
                (0, 7),
                (7, 15),
                (15, 15 + u64::try_from(object.len()).unwrap()),
            ]
            .map(|(start, end)| crate::SourceSpan::new(file.id, start, end).unwrap());
            let original = crate::RdfStatement::from_nquads_dgraph(source, &text, spans).unwrap();
            document
                .extensions
                .push(new_rdf_statement_envelope(file.provenance, &original).unwrap());
            let limits = IrLimits::default();
            let support = ExtensionSupport::default();
            let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([89; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let envelope = &rebound.extensions[0];
            let decoded = decode_rdf_statement_envelope(envelope).unwrap();
            assert_eq!(envelope.version, "3");
            assert_ne!(envelope.id, document.extensions[0].id);
            assert_eq!(decoded.format(), crate::RdfStatementFormat::NQuadsDgraph);
            assert_eq!(decoded.source_text(), text);
            assert_eq!(decoded.subject().dgraph_identifier(), Some("alice"));
            assert_eq!(decoded.predicate().dgraph_identifier(), Some("status"));
            assert_eq!(
                decoded.object().dgraph_identifier(),
                original.object().dgraph_identifier()
            );
            assert_eq!(
                decoded.object().dgraph_default_value(),
                original.object().dgraph_default_value()
            );
            assert!(decoded.graph().is_none());
            for term in [decoded.subject(), decoded.predicate(), decoded.object()] {
                assert_eq!(term.source().generation(), generation);
                assert_eq!(term.source().repository(), document.repository);
                assert_eq!(term.source().content_hash(), file.content_hash);
                assert!(term.iri().is_none());
                assert!(term.datatype().is_none());
            }
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            assert_eq!(
                chunk.rebind(generation, &limits, &support).unwrap(),
                rebound
            );
        }
    }

    #[test]
    fn rdf_statement_rebinds_all_term_sources_and_preserves_physical_duplicates() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let text = "<s:><p:>_:a.";
        for offset in [0, 13] {
            let source = SourceRef::new(
                document.repository,
                document.generation,
                crate::SourceSpan::new(file.id, offset, offset + 12).unwrap(),
                file.content_hash,
                None,
            );
            let spans = [(0, 4), (4, 8), (8, 11)].map(|(start, end)| {
                crate::SourceSpan::new(file.id, offset + start, offset + end).unwrap()
            });
            let statement = crate::RdfStatement::from_ntriples(source, text, spans).unwrap();
            document
                .extensions
                .push(new_rdf_statement_envelope(file.provenance, &statement).unwrap());
        }
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        assert_eq!(rebound.extensions.len(), 2);
        let decoded: Vec<_> = rebound
            .extensions
            .iter()
            .map(|extension| decode_rdf_statement_envelope(extension).unwrap())
            .collect();
        for statement in &decoded {
            assert_eq!(statement.source().generation(), generation);
            for term in [
                statement.subject(),
                statement.predicate(),
                statement.object(),
            ] {
                assert_eq!(term.source().generation(), generation);
            }
            assert_eq!(statement.source_text(), text);
        }
        assert!(decoded[0].object().same_blank_node(decoded[1].object()));
        assert_ne!(rebound.extensions[0].id, rebound.extensions[1].id);
        assert!(
            rebound
                .extensions
                .iter()
                .all(|e| !document.extensions.iter().any(|old| old.id == e.id))
        );
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        let again = chunk.rebind(generation, &limits, &support).unwrap();
        assert_eq!(again, rebound);
        let mut duplicate = document.clone();
        duplicate.extensions.push(duplicate.extensions[0].clone());
        assert_eq!(
            CanonicalNormalizedFileChunk::new(&duplicate, &limits, &support)
                .unwrap()
                .digest(),
            chunk.digest()
        );
        duplicate.extensions.last_mut().unwrap().payload.push(' ');
        assert!(CanonicalNormalizedFileChunk::new(&duplicate, &limits, &support).is_err());
        let mut corrupted = document;
        corrupted.extensions[0].payload.push(' ');
        assert!(CanonicalNormalizedFileChunk::new(&corrupted, &limits, &support).is_err());
    }

    #[test]
    fn rust_direct_call_rebinds_without_occurrence_identity_payloads() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let source = SourceRef::new(
            document.repository,
            document.generation,
            crate::SourceSpan::new(file.id, 2, 3).unwrap(),
            file.content_hash,
            None,
        );
        let proof = crate::RustDirectCall {
            target: document.entities[0].id,
            definition: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
            canonical_name: rootlight_ids::content_hash(b"target"),
        };
        document.extensions.push(
            new_rust_direct_call_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source,
                proof,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        assert_eq!(
            decode_rust_direct_call_envelope(&rebound.extensions[0]).unwrap(),
            proof
        );
        assert_eq!(
            rebound.extensions[0]
                .evidence
                .source
                .as_ref()
                .unwrap()
                .generation(),
            generation
        );
        assert_ne!(rebound.extensions[0].id, document.extensions[0].id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
    }

    #[test]
    fn groovy_binding_rebinds_with_generation_neutral_import_spans() {
        use crate::SourceSpan;
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let source = SourceRef::new(
            document.repository,
            document.generation,
            SourceSpan::new(file.id, 2, 3).unwrap(),
            file.content_hash,
            None,
        );
        let binding = crate::GroovyImportedType {
            import: SourceSpan::new(file.id, 0, 1).unwrap(),
            target: rootlight_ids::content_hash(b"sample.Widget"),
        };
        document.extensions.push(
            new_groovy_binding_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source,
                binding,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let envelope = &rebound.extensions[0];
        assert_eq!(decode_groovy_binding_envelope(envelope).unwrap(), binding);
        assert_eq!(envelope.generation, generation);
        assert_eq!(
            envelope.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert_ne!(envelope.id, document.extensions[0].id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn typescript_module_import_rebinds_with_physical_literal_span() {
        use crate::SourceSpan;
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let source = SourceRef::new(
            document.repository,
            document.generation,
            SourceSpan::new(file.id, 0, 3).unwrap(),
            file.content_hash,
            None,
        );
        let binding = crate::TypeScriptModuleImport {
            literal: SourceSpan::new(file.id, 1, 2).unwrap(),
            module: "./events".to_owned(),
        };
        document.extensions.push(
            crate::new_typescript_module_import_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source,
                &binding,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let envelope = &rebound.extensions[0];
        assert_eq!(
            crate::decode_typescript_module_import_envelope(envelope).unwrap(),
            binding
        );
        assert_eq!(envelope.generation, generation);
        assert_eq!(
            envelope.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert_ne!(envelope.id, document.extensions[0].id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn typescript_compiler_module_rebinds_sources_and_complete_packet_parents() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = document.files[0].clone();
        let full = file.evidence.source.clone().unwrap();
        let context = rootlight_ids::content_hash(b"compiler-context");
        let mut parents = vec![FactRef::Fact(file.provenance)];
        for kind in [
            crate::TypeScriptProgramCaptureKind::Request,
            crate::TypeScriptProgramCaptureKind::Response,
        ] {
            let packet = crate::new_typescript_program_capture_envelope(
                document.repository,
                document.generation,
                file.provenance,
                context,
                &crate::TypeScriptProgramCaptureChunk {
                    kind,
                    provider: context,
                    packet_hash: rootlight_ids::content_hash(b"{}"),
                    packet_bytes: 2,
                    index: 0,
                    text: "{}".to_owned(),
                },
            )
            .unwrap();
            parents.push(FactRef::Fact(packet.id));
            document.extensions.push(packet);
        }
        let proof = crate::TypeScriptCompilerModule {
            literal: crate::SourceSpan::new(file.id, 1, 2).unwrap(),
            module: "./dep".to_owned(),
            target: full.clone(),
            inventory: crate::typescript_compiler_module_inventory(&document.files, || true)
                .unwrap(),
            context,
            bundle: rootlight_ids::content_hash(b"bundle"),
            profiles: vec![crate::TypeScriptCompilerModuleProfile {
                id: "check".to_owned(),
                configuration_sources: vec![full.clone()],
                effective_options: context,
                lookups: vec![crate::TypeScriptCompilerModuleLookup {
                    path: "/__rootlight_project__/dep.ts".to_owned(),
                    operation: "file_exists".to_owned(),
                    outcome: crate::TypeScriptCompilerModuleLookupOutcome::Present,
                    source: Some(full.clone()),
                    content_hash: Some(full.content_hash()),
                }],
            }],
        };
        document.extensions.push(
            crate::new_typescript_compiler_module_envelope(
                document.repository,
                document.generation,
                file.provenance,
                full,
                &proof,
                &parents,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let envelope = rebound
            .extensions
            .iter()
            .find(|e| e.namespace == crate::TYPESCRIPT_COMPILER_MODULE_NAMESPACE)
            .unwrap();
        let retained = crate::decode_typescript_compiler_module_envelope(envelope).unwrap();
        assert_eq!(retained.literal, proof.literal);
        assert_eq!(retained.inventory, proof.inventory);
        assert_eq!(retained.target.generation(), generation);
        assert_eq!(
            retained.profiles[0].configuration_sources[0].generation(),
            generation
        );
        assert_eq!(
            retained.profiles[0].lookups[0]
                .source
                .as_ref()
                .unwrap()
                .generation(),
            generation
        );
        assert!(
            envelope
                .evidence
                .derivation
                .contains(&FactRef::Fact(rebound.files[0].provenance))
        );
        for packet in rebound
            .extensions
            .iter()
            .filter(|e| e.namespace == crate::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        {
            assert!(
                envelope
                    .evidence
                    .derivation
                    .contains(&FactRef::Fact(packet.id))
            );
            assert!(!parents.contains(&FactRef::Fact(packet.id)));
        }
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
    }

    #[test]
    fn typescript_compiler_jsx_rebinds_sources_and_capture_parents() {
        let original = crate::typescript_compiler_jsx::tests::fixture();
        let proof = crate::decode_typescript_compiler_jsx_envelope(&original).unwrap();
        let mut ids = FactIdMap {
            entries: vec![
                (original.provenance, Some(FactId::from_bytes([42; 20]))),
                (
                    FactId::from_bytes([8; 20]),
                    Some(FactId::from_bytes([43; 20])),
                ),
            ],
        };
        ids.entries.sort_unstable_by_key(|entry| entry.0);
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = rebind_extension(
            original.clone(),
            original.repository,
            generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let retained = crate::decode_typescript_compiler_jsx_envelope(&rebound).unwrap();
        assert_eq!(retained.element, proof.element);
        assert_eq!(retained.target, proof.target);
        assert_eq!(retained.tag, proof.tag);
        assert_eq!(retained.inventory, proof.inventory);
        assert_eq!(retained.declaration.generation(), generation);
        assert_eq!(retained.declaration_name.generation(), generation);
        assert_eq!(
            retained.profiles[0].configuration_sources[0].generation(),
            generation
        );
        assert_eq!(rebound.provenance, FactId::from_bytes([42; 20]));
        assert!(
            rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(FactId::from_bytes([43; 20])))
        );
        assert_ne!(rebound.id, original.id);
        ids.entries
            .retain(|entry| entry.0 != FactId::from_bytes([8; 20]));
        assert!(matches!(
            rebind_extension(
                original.clone(),
                original.repository,
                generation,
                &ids,
                &mut || true
            ),
            Err(NormalizedRebindError::ExternalFactReference)
        ));
    }

    #[test]
    fn typescript_compiler_library_key_rebinds_capture_parents_but_not_library_spans() {
        let original = crate::typescript_compiler_library_key::tests::fixture();
        let proof = crate::decode_typescript_compiler_library_key_envelope(&original).unwrap();
        let mut ids = FactIdMap {
            entries: vec![
                (original.provenance, Some(FactId::from_bytes([42; 20]))),
                (
                    FactId::from_bytes([8; 20]),
                    Some(FactId::from_bytes([43; 20])),
                ),
            ],
        };
        ids.entries.sort_unstable_by_key(|entry| entry.0);
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = rebind_extension(
            original.clone(),
            original.repository,
            generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let retained = crate::decode_typescript_compiler_library_key_envelope(&rebound).unwrap();
        assert_eq!(
            retained,
            crate::TypeScriptCompilerLibraryKey {
                profiles: proof
                    .profiles
                    .iter()
                    .map(|profile| crate::TypeScriptCompilerLibraryKeyProfile {
                        configuration_sources: profile
                            .configuration_sources
                            .iter()
                            .cloned()
                            .map(|source| rebind_source(source, generation))
                            .collect(),
                        ..profile.clone()
                    })
                    .collect(),
                ..proof
            }
        );
        assert_eq!(
            rebound.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert_eq!(rebound.provenance, FactId::from_bytes([42; 20]));
        assert!(
            rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(FactId::from_bytes([43; 20])))
        );
        assert_ne!(rebound.id, original.id);
        ids.entries
            .retain(|entry| entry.0 != FactId::from_bytes([8; 20]));
        assert!(matches!(
            rebind_extension(
                original.clone(),
                original.repository,
                generation,
                &ids,
                &mut || true,
            ),
            Err(NormalizedRebindError::ExternalFactReference)
        ));
    }

    #[test]
    fn typescript_compiler_library_key_preserves_generation_neutral_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let source = document.files[0].evidence.source.clone().unwrap();
        let file = source.span().file();
        let mut proof = crate::decode_typescript_compiler_library_key_envelope(
            &crate::typescript_compiler_library_key::tests::fixture(),
        )
        .unwrap();
        proof.field = document.entities[0].id;
        proof.bracketed_name = crate::SourceSpan::new(file, 0, 18).unwrap();
        proof.receiver = crate::SourceSpan::new(file, 1, 7).unwrap();
        proof.member = crate::SourceSpan::new(file, 8, 16).unwrap();
        proof.profiles[0].configuration_sources = vec![source.clone()];
        let envelope = crate::new_typescript_compiler_library_key_envelope(
            document.repository,
            document.generation,
            document.files[0].provenance,
            source,
            &proof,
            &[
                FactRef::Fact(document.files[0].provenance),
                FactRef::Fact(document.occurrences[0].id),
            ],
        )
        .unwrap();
        document.extensions.push(envelope.clone());
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([89; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let retained = rebound
            .extensions
            .iter()
            .find(|extension| {
                extension.namespace == crate::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
            })
            .unwrap();
        let retained = crate::decode_typescript_compiler_library_key_envelope(retained).unwrap();
        assert_eq!(retained.declaration, proof.declaration);
        assert_eq!(retained.receiver_declaration, proof.receiver_declaration);
        assert_eq!(retained.field, proof.field);
        assert_eq!(
            retained.profiles[0].configuration_sources[0].generation(),
            generation
        );
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
    }

    #[test]
    fn typescript_compiler_local_key_rebinds_local_sources_and_capture_parents() {
        let original = crate::typescript_compiler_local_key::tests::fixture();
        let proof = crate::decode_typescript_compiler_local_key_envelope(&original).unwrap();
        let mut ids = FactIdMap {
            entries: vec![
                (original.provenance, Some(FactId::from_bytes([42; 20]))),
                (
                    FactId::from_bytes([8; 20]),
                    Some(FactId::from_bytes([43; 20])),
                ),
            ],
        };
        ids.entries.sort_unstable_by_key(|entry| entry.0);
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = rebind_extension(
            original.clone(),
            original.repository,
            generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let retained = crate::decode_typescript_compiler_local_key_envelope(&rebound).unwrap();
        assert_eq!(retained.field, proof.field);
        assert_eq!(retained.target, proof.target);
        assert_eq!(retained.bracketed_name, proof.bracketed_name);
        assert_eq!(retained.key_use, proof.key_use);
        assert_eq!(retained.receiver_declaration, proof.receiver_declaration);
        assert_eq!(retained.receiver_name, proof.receiver_name);
        assert_eq!(retained.receiver_type, proof.receiver_type);
        for source in [
            &retained.declaration,
            &retained.declaration_name,
            &retained.initializer,
            &retained.callee,
            &retained.profiles[0].configuration_sources[0],
            rebound.evidence.source.as_ref().unwrap(),
        ] {
            assert_eq!(source.generation(), generation);
        }
        assert_eq!(rebound.provenance, FactId::from_bytes([42; 20]));
        assert!(
            rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(FactId::from_bytes([43; 20])))
        );
        assert_ne!(rebound.id, original.id);
        ids.entries
            .retain(|entry| entry.0 != FactId::from_bytes([8; 20]));
        assert!(matches!(
            rebind_extension(
                original.clone(),
                original.repository,
                generation,
                &ids,
                &mut || true
            ),
            Err(NormalizedRebindError::ExternalFactReference)
        ));
    }

    #[test]
    fn typescript_compiler_local_key_preserves_generation_neutral_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = document.files[0].clone();
        let source = |start, end| {
            SourceRef::new(
                document.repository,
                document.generation,
                crate::SourceSpan::new(file.id, start, end).unwrap(),
                file.content_hash,
                None,
            )
        };
        let mut proof = crate::decode_typescript_compiler_local_key_envelope(
            &crate::typescript_compiler_local_key::tests::fixture(),
        )
        .unwrap();
        let mut target = document.entities[0].clone();
        target.id = rootlight_ids::SymbolId::from_bytes([55; 20]);
        document.entities.push(target.clone());
        proof.field = document.entities[0].id;
        proof.target = target.id;
        proof.bracketed_name = source(0, 5).span();
        proof.key_use = source(1, 4).span();
        proof.declaration = source(10, 24);
        proof.declaration_name = source(10, 13);
        proof.initializer = source(16, 24);
        proof.callee = source(16, 22);
        proof.profiles[0].configuration_sources = vec![source(0, file.byte_length)];
        document.extensions.push(
            crate::new_typescript_compiler_local_key_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source(0, 8),
                &proof,
                &[
                    FactRef::Fact(file.provenance),
                    FactRef::Fact(document.occurrences[0].id),
                ],
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([89; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let retained = rebound
            .extensions
            .iter()
            .find(|extension| extension.namespace == crate::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE)
            .unwrap();
        let retained = crate::decode_typescript_compiler_local_key_envelope(retained).unwrap();
        assert_eq!(retained.field, proof.field);
        assert_eq!(retained.target, proof.target);
        assert_eq!(retained.receiver_declaration, proof.receiver_declaration);
        assert_eq!(retained.declaration.generation(), generation);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
    }

    #[test]
    fn typescript_compiler_key_rebinds_all_source_witnesses_and_module_proof() {
        let original = crate::typescript_compiler_key::tests::fixture();
        let proof = crate::decode_typescript_compiler_key_envelope(&original).unwrap();
        let mut ids = FactIdMap {
            entries: vec![
                (original.provenance, Some(FactId::from_bytes([42; 20]))),
                (proof.module_proof, Some(FactId::from_bytes([43; 20]))),
            ],
        };
        ids.entries.sort_unstable_by_key(|entry| entry.0);
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = rebind_extension(
            original.clone(),
            original.repository,
            generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let retained = crate::decode_typescript_compiler_key_envelope(&rebound).unwrap();
        assert_eq!(retained.field, proof.field);
        assert_eq!(retained.target, proof.target);
        assert_eq!(retained.bracketed_name, proof.bracketed_name);
        assert_eq!(retained.key_use, proof.key_use);
        assert_eq!(retained.module_proof, FactId::from_bytes([43; 20]));
        assert_eq!(rebound.provenance, FactId::from_bytes([42; 20]));
        for source in [
            &retained.import_statement,
            &retained.import_specifier,
            &retained.import_local_name,
            &retained.imported_name_span,
            &retained.declaration,
            &retained.declaration_name,
            &retained.unique_symbol_annotation,
        ] {
            assert_eq!(source.generation(), generation);
        }
        assert_eq!(
            rebound.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert!(
            rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(retained.module_proof))
        );
        assert!(
            rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(rebound.provenance))
        );
        assert!(
            !rebound
                .evidence
                .derivation
                .contains(&FactRef::Fact(proof.module_proof))
        );
        assert_ne!(rebound.id, original.id);
        ids.entries.retain(|entry| entry.0 != proof.module_proof);
        assert!(matches!(
            rebind_extension(
                original.clone(),
                original.repository,
                generation,
                &ids,
                &mut || true
            ),
            Err(NormalizedRebindError::ExternalFactReference)
        ));
        let mut document = NormalizedIrDocument::empty(original.repository, original.generation);
        document.extensions.push(original);
        require_supported_extensions_with_checkpoint(&document, &mut || true).unwrap();
    }

    #[test]
    fn typescript_computed_key_rebinds_generation_without_changing_source_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = document.files[0].clone();
        let span = |start, end| crate::SourceSpan::new(file.id, start, end).unwrap();
        let source = |range| {
            SourceRef::new(
                document.repository,
                document.generation,
                range,
                file.content_hash,
                None,
            )
        };
        let mut field = document.entities[0].clone();
        field.id = rootlight_ids::SymbolId::from_bytes([33; 20]);
        field.kind = EntityKind::Field;
        field.language = "typescript".into();
        field.canonical_name = "<computed-property>".into();
        field.display_name = "[K]".into();
        field.qualified_name = "fixture::<computed-property>".into();
        field.flags = vec![crate::EntityFlag::Synthetic];
        field.container = Some(ContainerRef::Entity(document.entities[0].id));
        field.evidence = FactEvidence {
            source: Some(source(span(20, 26))),
            derivation: Vec::new(),
        };
        let mut target = document.entities[0].clone();
        target.id = rootlight_ids::SymbolId::from_bytes([32; 20]);
        target.kind = EntityKind::Variable;
        target.language = "typescript".into();
        target.canonical_name = "K".into();
        target.display_name = "K".into();
        target.qualified_name = "K".into();
        target.container = Some(ContainerRef::File(file.id));
        target.evidence = FactEvidence {
            source: Some(source(span(0, 15))),
            derivation: Vec::new(),
        };
        let binding = crate::TypeScriptComputedKeyBinding {
            field: field.id,
            target: target.id,
            bracketed_name: span(20, 23),
            key_use: span(21, 22),
            declaration: span(0, 15),
            declaration_name: span(0, 1),
            unique_symbol_annotation: span(2, 15),
        };
        let envelope = crate::new_typescript_computed_key_binding_envelope(
            document.repository,
            document.generation,
            file.provenance,
            source(span(20, 26)),
            &binding,
        )
        .unwrap();
        document.entities.extend([field, target]);
        document.extensions.push(envelope.clone());
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        assert_eq!(
            crate::decode_typescript_computed_key_binding_envelope(&rebound.extensions[0]).unwrap(),
            binding
        );
        assert_eq!(rebound.extensions[0].generation, generation);
        assert_eq!(
            rebound.extensions[0]
                .evidence
                .source
                .as_ref()
                .unwrap()
                .generation(),
            generation
        );
        assert_ne!(rebound.extensions[0].id, envelope.id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn typescript_object_key_expression_rebinds_without_evaluating_or_renaming_field() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = document.files[0].clone();
        let span = |start, end| crate::SourceSpan::new(file.id, start, end).unwrap();
        let source = SourceRef::new(
            document.repository,
            document.generation,
            span(6, 26),
            file.content_hash,
            None,
        );
        let mut field = document.entities[0].clone();
        field.id = rootlight_ids::SymbolId::from_bytes([33; 20]);
        field.kind = EntityKind::Field;
        field.language = "typescript".into();
        field.canonical_name = "<computed-property>".into();
        field.display_name = "[options.attr]".into();
        field.qualified_name = "fixture::<computed-property>".into();
        field.flags = vec![crate::EntityFlag::Synthetic];
        field.container = Some(ContainerRef::Entity(document.entities[0].id));
        field.evidence = FactEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        };
        let mut parameter = field.clone();
        parameter.id = rootlight_ids::SymbolId::from_bytes([34; 20]);
        parameter.kind = EntityKind::Parameter;
        parameter.canonical_name = "options".into();
        parameter.display_name = "options".into();
        parameter.qualified_name = "fixture::options".into();
        parameter.flags.clear();
        parameter.evidence.source = Some(SourceRef::new(
            document.repository,
            document.generation,
            span(0, 5),
            file.content_hash,
            None,
        ));
        let field_id = field.id;
        let parameter_id = parameter.id;
        document.entities.extend([field, parameter]);
        for value in [
            crate::TypeScriptObjectKeyValue::Unevaluated,
            crate::TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                parameter: parameter_id,
                receiver: span(7, 14),
                member_name: span(15, 19),
            },
        ] {
            let expression = crate::TypeScriptObjectKeyExpression {
                field: field_id,
                bracketed_name: span(6, 20),
                expression: span(7, 19),
                value,
            };
            let envelope = crate::new_typescript_object_key_expression_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source.clone(),
                &expression,
            )
            .unwrap();
            let mut selected = document.clone();
            selected.extensions.push(envelope.clone());
            let limits = IrLimits::default();
            let support = ExtensionSupport::default();
            let chunk = CanonicalNormalizedFileChunk::new(&selected, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([88; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let retained = rebound
                .extensions
                .iter()
                .find(|item| item.namespace == crate::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
                .unwrap();
            assert_eq!(
                crate::decode_typescript_object_key_expression_envelope(retained).unwrap(),
                expression
            );
            assert_eq!(retained.generation, generation);
            assert_eq!(retained.version, envelope.version);
            assert_eq!(
                retained.evidence.source.as_ref().unwrap().generation(),
                generation
            );
            assert_ne!(retained.id, envelope.id);
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            let retained_field = rebound
                .entities
                .iter()
                .find(|item| item.id == expression.field)
                .unwrap();
            assert_eq!(retained_field.canonical_name, "<computed-property>");
            assert_eq!(retained_field.display_name, "[options.attr]");
            validate_ir_document(&rebound, &limits, &support).unwrap();

            let item = selected.extensions.first_mut().unwrap();
            item.payload.push(' ');
            assert_eq!(
                CanonicalNormalizedFileChunk::new(&selected, &limits, &support),
                Err(NormalizedRebindError::IdentityRecipe)
            );
        }
    }

    #[test]
    fn typescript_object_spread_rebinds_without_expanding_properties_or_renaming_object() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = document.files[0].clone();
        let span = |start, end| crate::SourceSpan::new(file.id, start, end).unwrap();
        let source = |range| {
            SourceRef::new(
                document.repository,
                document.generation,
                range,
                file.content_hash,
                None,
            )
        };
        let mut object = document.entities[0].clone();
        object.id = rootlight_ids::SymbolId::from_bytes([35; 20]);
        object.kind = EntityKind::Struct;
        object.language = "typescript".into();
        object.canonical_name = "<object-literal>".into();
        object.display_name = "<object-literal>".into();
        object.qualified_name = "fixture::<object-literal>".into();
        object.flags = vec![crate::EntityFlag::Synthetic];
        object.container = Some(ContainerRef::File(file.id));
        object.evidence = FactEvidence {
            source: Some(source(span(6, 24))),
            derivation: Vec::new(),
        };
        let object_id = object.id;
        document.entities.push(object);
        for end in [13, 18] {
            let spread = crate::TypeScriptObjectSpread {
                object: object_id,
                operand: span(11, end),
                properties: crate::TypeScriptObjectSpreadProperties::Unexpanded,
            };
            let envelope = crate::new_typescript_object_spread_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source(span(8, end)),
                &spread,
            )
            .unwrap();
            let mut selected = document.clone();
            selected.extensions.push(envelope.clone());
            let limits = IrLimits::default();
            let support = ExtensionSupport::default();
            let chunk = CanonicalNormalizedFileChunk::new(&selected, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([89; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let retained = rebound
                .extensions
                .iter()
                .find(|item| item.namespace == crate::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE)
                .unwrap();
            assert_eq!(
                crate::decode_typescript_object_spread_envelope(retained).unwrap(),
                spread
            );
            assert_eq!(retained.version, "1");
            assert_eq!(retained.generation, generation);
            assert_eq!(
                retained.evidence.source.as_ref().unwrap().generation(),
                generation
            );
            assert_eq!(
                retained.evidence.source.as_ref().unwrap().span(),
                span(8, end)
            );
            assert_ne!(retained.id, envelope.id);
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            let retained_object = rebound
                .entities
                .iter()
                .find(|entity| entity.id == object_id)
                .unwrap();
            assert_eq!(retained_object.kind, EntityKind::Struct);
            assert_eq!(retained_object.canonical_name, "<object-literal>");
            assert_eq!(rebound.entities.len(), document.entities.len());
            assert_eq!(rebound.occurrences.len(), document.occurrences.len());
            assert_eq!(rebound.relations.len(), document.relations.len());
            validate_ir_document(&rebound, &limits, &support).unwrap();

            selected.extensions[0].payload.push(' ');
            assert_eq!(
                CanonicalNormalizedFileChunk::new(&selected, &limits, &support),
                Err(NormalizedRebindError::IdentityRecipe)
            );
        }
    }

    #[test]
    fn typescript_program_capture_rebinds_source_free_packets() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let provider = rootlight_ids::content_hash(b"configured-provider");
        let packet = b"{\"request_id\":\"opaque\"}";
        let payload = crate::TypeScriptProgramCaptureChunk {
            kind: crate::TypeScriptProgramCaptureKind::Request,
            provider,
            packet_hash: rootlight_ids::content_hash(packet),
            packet_bytes: packet.len(),
            index: 0,
            text: String::from_utf8(packet.to_vec()).unwrap(),
        };
        let envelope = crate::new_typescript_program_capture_envelope(
            document.repository,
            document.generation,
            document.provenance[0].id,
            provider,
            &payload,
        )
        .unwrap();
        document.extensions.push(envelope.clone());
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([88; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let retained = &rebound.extensions[0];
        assert_eq!(
            crate::decode_typescript_program_capture_envelope(retained).unwrap(),
            payload
        );
        assert_eq!(retained.generation, generation);
        assert!(retained.evidence.source.is_none());
        assert_eq!(
            retained.evidence.derivation,
            [FactRef::Fact(retained.provenance)]
        );
        assert!(
            rebound
                .provenance
                .iter()
                .any(|record| record.id == retained.provenance)
        );
        assert_ne!(retained.provenance, envelope.provenance);
        assert_ne!(retained.id, envelope.id);
        assert_eq!(
            crate::decode_typescript_program_capture_packet(
                &rebound.extensions,
                payload.kind,
                provider
            )
            .unwrap(),
            packet
        );
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
    }

    #[test]
    fn groovy_call_context_rebinds_without_changing_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let span = crate::SourceSpan::new(file.id, 0, file.byte_length).unwrap();
        let source = SourceRef::new(
            document.repository,
            document.generation,
            span,
            file.content_hash,
            None,
        );
        let lookup = crate::GroovyCallLookup {
            name: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
            name_hash: rootlight_ids::content_hash(b"f"),
            spelling: "f".into(),
            arguments: crate::GroovyCallArguments::default(),
            enclosing_type: Some(span),
            enclosing_callable: Some(span),
            lexical_binding: false,
            static_context: true,
        };
        let import = crate::GroovyStaticImport {
            name: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
            alias: Some(crate::SourceSpan::new(file.id, 1, 2).unwrap()),
            owner: rootlight_ids::content_hash(b"sample.Tools"),
            member: Some(rootlight_ids::content_hash(b"f")),
            binding: Some(lookup.name_hash),
            member_spelling: Some("f".into()),
            binding_spelling: Some("f".into()),
        };
        let envelopes = [
            new_groovy_value_lookup_envelope(
                document.repository,
                document.generation,
                file.provenance,
                SourceRef::new(
                    document.repository,
                    document.generation,
                    lookup.name,
                    file.content_hash,
                    None,
                ),
                crate::GroovyValueLookup {
                    spelling: "f".into(),
                    name_hash: lookup.name_hash,
                    enclosing_type: Some(span),
                    enclosing_callable: Some(span),
                    lexical_binding: false,
                    static_context: true,
                    read_only: false,
                    write_kind: Some(crate::GroovyValueWrite::Assignment),
                },
            )
            .unwrap(),
            new_groovy_call_lookup_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source.clone(),
                lookup.clone(),
            )
            .unwrap(),
            new_groovy_static_import_envelope(
                document.repository,
                document.generation,
                file.provenance,
                source,
                import.clone(),
            )
            .unwrap(),
        ];
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        for original in envelopes {
            document.extensions = vec![original.clone()];
            let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([87; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let envelope = &rebound.extensions[0];
            if envelope.namespace == GROOVY_CALL_LOOKUP_NAMESPACE {
                assert_eq!(
                    decode_groovy_call_lookup_envelope(envelope).unwrap(),
                    lookup
                );
            } else if envelope.namespace == GROOVY_VALUE_LOOKUP_NAMESPACE {
                let value = decode_groovy_value_lookup_envelope(envelope).unwrap();
                assert_eq!(value.spelling, "f");
                assert!(!value.read_only);
                assert_eq!(value.write_kind, Some(crate::GroovyValueWrite::Assignment));
            } else {
                assert_eq!(
                    decode_groovy_static_import_envelope(envelope).unwrap(),
                    import
                );
            }
            assert_eq!(envelope.generation, generation);
            assert_eq!(
                envelope.evidence.source.as_ref().unwrap().generation(),
                generation
            );
            assert_ne!(envelope.id, original.id);
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            validate_ir_document(&rebound, &limits, &support).unwrap();
            document.extensions[0].payload.push(' ');
            assert!(CanonicalNormalizedFileChunk::new(&document, &limits, &support).is_err());
        }
    }

    #[test]
    fn encoded_groovy_context_rebinding_preserves_encoding() {
        for encoding in [
            crate::SourceTextEncoding::Utf16Le,
            crate::SourceTextEncoding::Utf16Be,
        ] {
            let mut document = fixture_with_lexical_extension();
            document.extensions.clear();
            let file = &document.files[0];
            let name = crate::SourceSpan::new(file.id, 0, 2).unwrap();
            let source = SourceRef::new(
                document.repository,
                document.generation,
                name,
                file.content_hash,
                None,
            );
            let value = crate::GroovyValueLookup {
                spelling: "f".into(),
                name_hash: rootlight_ids::content_hash(b"f"),
                enclosing_type: None,
                enclosing_callable: None,
                lexical_binding: false,
                static_context: false,
                read_only: true,
                write_kind: None,
            };
            let value_envelope = new_groovy_value_lookup_envelope_with_encoding(
                document.repository,
                document.generation,
                file.provenance,
                source,
                value.clone(),
                Some(encoding),
            )
            .unwrap();
            let owner = crate::SourceSpan::new(file.id, 0, 4).unwrap();
            let full_source = SourceRef::new(
                document.repository,
                document.generation,
                owner,
                file.content_hash,
                None,
            );
            let call = crate::GroovyCallLookup {
                name,
                name_hash: value.name_hash,
                spelling: value.spelling.clone(),
                arguments: crate::GroovyCallArguments::default(),
                enclosing_type: Some(owner),
                enclosing_callable: Some(owner),
                lexical_binding: false,
                static_context: true,
            };
            let import = crate::GroovyStaticImport {
                name,
                alias: Some(crate::SourceSpan::new(file.id, 2, 4).unwrap()),
                owner: rootlight_ids::content_hash(b"sample.Tools"),
                member: Some(value.name_hash),
                binding: Some(rootlight_ids::content_hash(b"g")),
                member_spelling: Some("f".into()),
                binding_spelling: Some("g".into()),
            };
            let call_envelope = new_groovy_call_lookup_envelope_with_encoding(
                document.repository,
                document.generation,
                file.provenance,
                full_source.clone(),
                call.clone(),
                Some(encoding),
            )
            .unwrap();
            let import_envelope = new_groovy_static_import_envelope_with_encoding(
                document.repository,
                document.generation,
                file.provenance,
                full_source,
                import.clone(),
                Some(encoding),
            )
            .unwrap();
            for original in [call_envelope, value_envelope, import_envelope] {
                document.extensions = vec![original.clone()];
                let limits = IrLimits::default();
                let support = ExtensionSupport::default();
                let chunk =
                    CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
                let generation = GenerationId::from_bytes([87; 20]);
                let rebound = chunk.rebind(generation, &limits, &support).unwrap();
                let envelope = &rebound.extensions[0];
                let assert_context =
                    |envelope: &ExtensionEnvelope| match envelope.namespace.as_str() {
                        GROOVY_CALL_LOOKUP_NAMESPACE => assert_eq!(
                            decode_groovy_call_lookup_envelope_with_encoding(envelope).unwrap(),
                            (call.clone(), Some(encoding)),
                        ),
                        GROOVY_VALUE_LOOKUP_NAMESPACE => assert_eq!(
                            decode_groovy_value_lookup_envelope_with_encoding(envelope).unwrap(),
                            (value.clone(), Some(encoding)),
                        ),
                        GROOVY_STATIC_IMPORT_NAMESPACE => assert_eq!(
                            decode_groovy_static_import_envelope_with_encoding(envelope).unwrap(),
                            (import.clone(), Some(encoding)),
                        ),
                        _ => panic!("fixture contains only groovy context namespaces"),
                    };
                assert_context(envelope);
                assert_eq!(envelope.namespace, original.namespace);
                assert_eq!(envelope.generation, generation);
                assert_eq!(envelope.version, "2");
                assert_eq!(envelope.payload, original.payload);
                assert_ne!(envelope.id, original.id);
                assert_eq!(
                    envelope.evidence.source.as_ref().unwrap().span(),
                    original.evidence.source.as_ref().unwrap().span(),
                );
                assert_eq!(
                    envelope.evidence.source.as_ref().unwrap().content_hash(),
                    file.content_hash
                );
                assert_eq!(
                    envelope.evidence.source.as_ref().unwrap().generation(),
                    generation
                );
                assert_eq!(
                    chunk.digest(),
                    CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                        .unwrap()
                        .digest()
                );
                let restored = chunk
                    .rebind(document.generation, &limits, &support)
                    .unwrap();
                let restored_envelope = &restored.extensions[0];
                assert_context(restored_envelope);
                assert_eq!(restored_envelope.version, original.version);
                assert_eq!(restored_envelope.namespace, original.namespace);
                assert_eq!(restored_envelope.payload, original.payload);
                assert_eq!(restored_envelope.generation, document.generation);
                assert_eq!(restored_envelope.evidence.source, original.evidence.source);
                assert_eq!(
                    chunk.digest(),
                    CanonicalNormalizedFileChunk::new(&restored, &limits, &support,)
                        .unwrap()
                        .digest()
                );
                validate_ir_document(&rebound, &limits, &support).unwrap();
                validate_ir_document(&restored, &limits, &support).unwrap();
            }
        }
    }

    #[test]
    fn vba_compilation_rebinds_sources_provenance_and_canonical_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let scope = crate::SourceSpan::new(file.id, 0, file.byte_length).unwrap();
        let model = crate::VbaCompilation {
            scope,
            complete: true,
            branches: vec![crate::VbaCompilationBranch {
                group: scope,
                region: crate::SourceSpan::new(file.id, 1, file.byte_length - 1).unwrap(),
                activity: crate::VbaCompilationActivity::Active,
            }],
        };
        let source = SourceRef::new(
            document.repository,
            document.generation,
            scope,
            file.content_hash,
            None,
        );
        let original = new_vba_compilation_envelope(
            document.repository,
            document.generation,
            file.provenance,
            source,
            model.clone(),
        )
        .unwrap();
        document.extensions.push(original.clone());
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let original_digest =
            canonical_generation_neutral_digests(&document, &limits, &support, || true).unwrap();
        for generation in [
            GenerationId::from_bytes([87; 20]),
            GenerationId::from_bytes([88; 20]),
        ] {
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let envelope = &rebound.extensions[0];
            let rebound_source = envelope.evidence.source.as_ref().unwrap();
            assert_eq!(decode_vba_compilation_envelope(envelope).unwrap(), model);
            assert_eq!(envelope.generation, generation);
            assert_eq!(rebound_source.generation(), generation);
            assert_eq!(rebound_source.repository(), document.repository);
            assert_eq!(rebound_source.span(), scope);
            assert_eq!(envelope.provenance, rebound.files[0].provenance);
            assert_ne!(envelope.provenance, original.provenance);
            assert_ne!(envelope.id, original.id);
            assert_eq!(
                envelope.evidence.derivation,
                vec![FactRef::File(scope.file())]
            );
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            assert_eq!(
                original_digest,
                canonical_generation_neutral_digests(&rebound, &limits, &support, || true).unwrap()
            );
            validate_ir_document(&rebound, &limits, &support).unwrap();
        }
        document.extensions[0].payload.push(' ');
        assert!(CanonicalNormalizedFileChunk::new(&document, &limits, &support).is_err());
    }

    #[test]
    fn groovy_members_rebind_without_changing_owner_or_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let member = crate::GroovyMember {
            owner: crate::SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            declaration: crate::SourceSpan::new(file.id, 0, 3).unwrap(),
            name: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
            storage: crate::GroovyMemberStorage::Static,
            visibility: crate::EntityVisibility::Public,
        };
        document.extensions.push(
            new_groovy_member_envelope(
                document.repository,
                document.generation,
                file.provenance,
                SourceRef::new(
                    document.repository,
                    document.generation,
                    crate::SourceSpan::new(file.id, 0, 3).unwrap(),
                    file.content_hash,
                    None,
                ),
                member,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let envelope = &rebound.extensions[0];
        assert_eq!(decode_groovy_member_envelope(envelope).unwrap(), member);
        assert_eq!(envelope.generation, generation);
        assert_eq!(
            envelope.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert_ne!(envelope.id, document.extensions[0].id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        document.extensions[0].payload.push(' ');
        assert!(CanonicalNormalizedFileChunk::new(&document, &limits, &support).is_err());
    }

    #[test]
    fn groovy_callable_rebinds_without_changing_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let shape = crate::GroovyCallable {
            name: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
            name_identity: Some(crate::GroovyCallableName {
                spelling_hash: rootlight_ids::content_hash(b"f"),
                canonical_hash: rootlight_ids::content_hash(b"f"),
            }),
            parameters: crate::SourceSpan::new(file.id, 1, 3).unwrap(),
            parameter_count: 0,
            required_parameter_count: 0,
            variadic: false,
            dispatch: crate::GroovyCallableDispatch::Static,
            visibility: crate::GroovyCallableVisibility::Public,
            return_type: crate::GroovyCallableReturnType::PrimitiveBoolean,
        };
        document.extensions.push(
            new_groovy_callable_envelope(
                document.repository,
                document.generation,
                file.provenance,
                SourceRef::new(
                    document.repository,
                    document.generation,
                    crate::SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
                    file.content_hash,
                    None,
                ),
                shape,
            )
            .unwrap(),
        );
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
        let generation = GenerationId::from_bytes([87; 20]);
        let rebound = chunk.rebind(generation, &limits, &support).unwrap();
        let envelope = &rebound.extensions[0];
        assert_eq!(decode_groovy_callable_envelope(envelope).unwrap(), shape);
        assert_eq!(envelope.generation, generation);
        assert_eq!(
            envelope.evidence.source.as_ref().unwrap().generation(),
            generation
        );
        assert_ne!(envelope.id, document.extensions[0].id);
        assert_eq!(
            chunk.digest(),
            CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                .unwrap()
                .digest()
        );
        validate_ir_document(&rebound, &limits, &support).unwrap();
        document.extensions[0].payload.push(' ');
        assert!(CanonicalNormalizedFileChunk::new(&document, &limits, &support).is_err());
    }

    #[test]
    fn groovy_type_lookup_rebinds_owner_context_without_changing_chunk_identity() {
        let mut document = fixture_with_lexical_extension();
        document.extensions.clear();
        let file = &document.files[0];
        let local_lookup = crate::GroovyTypeLookup {
            owner: crate::SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
            name: "Outer.Inner".into(),
            fallback_import: None,
            fallback_local: Some(crate::SourceSpan::new(file.id, 0, 1).unwrap()),
        };
        let import_lookup = crate::GroovyTypeLookup {
            name: "Inner".into(),
            fallback_import: Some(crate::GroovyImportedType {
                import: crate::SourceSpan::new(file.id, 0, 1).unwrap(),
                target: rootlight_ids::content_hash(b"sample.Inner"),
            }),
            fallback_local: None,
            ..local_lookup.clone()
        };
        for lookup in [local_lookup, import_lookup] {
            let mut document = document.clone();
            let file = &document.files[0];
            document.extensions.push(
                new_groovy_type_lookup_envelope(
                    document.repository,
                    document.generation,
                    file.provenance,
                    SourceRef::new(
                        document.repository,
                        document.generation,
                        crate::SourceSpan::new(file.id, 2, 3).unwrap(),
                        file.content_hash,
                        None,
                    ),
                    lookup.clone(),
                )
                .unwrap(),
            );
            let limits = IrLimits::default();
            let support = ExtensionSupport::default();
            let chunk = CanonicalNormalizedFileChunk::new(&document, &limits, &support).unwrap();
            let generation = GenerationId::from_bytes([87; 20]);
            let rebound = chunk.rebind(generation, &limits, &support).unwrap();
            let envelope = &rebound.extensions[0];
            assert_eq!(
                decode_groovy_type_lookup_envelope(envelope).unwrap(),
                lookup
            );
            assert_eq!(envelope.generation, generation);
            assert_eq!(
                envelope.evidence.source.as_ref().unwrap().generation(),
                generation
            );
            assert_ne!(envelope.id, document.extensions[0].id);
            assert_eq!(
                chunk.digest(),
                CanonicalNormalizedFileChunk::new(&rebound, &limits, &support)
                    .unwrap()
                    .digest()
            );
            validate_ir_document(&rebound, &limits, &support).unwrap();
            let mut tampered = document.clone();
            tampered.extensions[0].payload.push(' ');
            assert!(CanonicalNormalizedFileChunk::new(&tampered, &limits, &support).is_err());
        }
    }

    #[test]
    fn streamed_logical_digests_are_generation_independent_across_fact_order_flip() {
        let (original, _, _) = fixture_with_identity_extensions();
        let original_digests = canonical_generation_neutral_digests(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("original logical digests build");
        let chunk = CanonicalNormalizedFileChunk::new(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("fixture chunk builds");
        let mut flipped = None;
        for discriminator in 1..=u8::MAX {
            let candidate = chunk
                .rebind(
                    GenerationId::from_bytes([discriminator; 20]),
                    &IrLimits::default(),
                    &ExtensionSupport::default(),
                )
                .expect("candidate generation rebinds");
            let neutral = CanonicalGenerationNeutralDocument::new(
                &candidate,
                &IrLimits::default(),
                &ExtensionSupport::default(),
            )
            .expect("candidate neutralizes");
            let neutral_ids = candidate
                .extensions
                .iter()
                .map(|record| {
                    neutral
                        .rebind_fact_id(record.id)
                        .expect("extension identity is mapped")
                })
                .collect::<Vec<_>>();
            if !neutral_ids.windows(2).all(|pair| pair[0] < pair[1]) {
                flipped = Some(candidate);
                break;
            }
        }
        let flipped = flipped.expect("a generation-bound fact order flip is found");
        let flipped_digests = canonical_generation_neutral_digests(
            &flipped,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("flipped logical digests build");

        assert_eq!(flipped_digests, original_digests);
        assert_eq!(
            original_digests.records(),
            u64::try_from(
                fact_ids(&original).len() + original.files.len() + original.entities.len()
            )
            .expect("record count fits")
        );
    }

    #[test]
    fn streamed_logical_digests_bind_semantics_and_fail_closed() {
        let (original, _, _) = fixture_with_identity_extensions();
        let original_digests = canonical_generation_neutral_digests(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("original logical digests build");

        let mut semantic_edit = original.clone();
        semantic_edit.files[0].language = "go".to_owned();
        let semantic_digests = canonical_generation_neutral_digests(
            &semantic_edit,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("semantic edit remains valid");
        assert_ne!(semantic_digests.complete(), original_digests.complete());
        assert_eq!(
            semantic_digests.stable_identities(),
            original_digests.stable_identities()
        );

        let mut noncanonical = original.clone();
        noncanonical.entities[0].flags =
            vec![crate::EntityFlag::Test, crate::EntityFlag::Generated];
        assert!(matches!(
            canonical_generation_neutral_digests(
                &noncanonical,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || true
            ),
            Err(NormalizedRebindError::InvalidDocument)
        ));

        let mut opaque = original.clone();
        opaque.extensions[0].namespace = "dev.rootlight.opaque".to_owned();
        let preservation = ExtensionSupport {
            unknown_noncritical: UnknownNoncriticalExtensionPolicy::Preserve,
            ..ExtensionSupport::default()
        };
        assert!(matches!(
            canonical_generation_neutral_digests(
                &opaque,
                &IrLimits::default(),
                &preservation,
                || true
            ),
            Err(NormalizedRebindError::UnsupportedExtension)
        ));
        assert!(matches!(
            canonical_generation_neutral_digests(
                &original,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || false
            ),
            Err(NormalizedRebindError::Interrupted)
        ));
        let mut workspace_checkpoints = 0_u8;
        assert!(matches!(
            generation_neutral_workspace_bytes(&original, || {
                workspace_checkpoints = workspace_checkpoints.saturating_add(1);
                workspace_checkpoints < 2
            }),
            Err(NormalizedRebindError::Interrupted)
        ));
        assert_eq!(workspace_checkpoints, 2);
    }

    #[test]
    fn mapped_projection_matches_fresh_recipes_for_every_fact_category() {
        let mut exercised = [false; 8];
        for document in [
            fixture_with_lexical_extension(),
            fixture_with_identity_extensions().0,
        ] {
            for generation in [GENERATION_NEUTRAL_ID, GenerationId::from_bytes([91; 20])] {
                let ids = derive_fact_id_map(&document, generation, || true).unwrap();
                let mut derived = NormalizedIrDocument::empty(document.repository, generation);
                let mut reused = NormalizedIrDocument::empty(document.repository, generation);
                for (_, location) in fact_locations(&document, &mut || true).unwrap() {
                    let mapped_id = ids.get(location.id(&document)).unwrap();
                    let derived_id = rebind_node(
                        location.node(&document),
                        TypedFactIdentity::Derive,
                        document.repository,
                        generation,
                        &ids,
                        &mut derived,
                        &mut || true,
                    )
                    .unwrap();
                    let reused_id = rebind_node(
                        location.node(&document),
                        TypedFactIdentity::Reuse(mapped_id),
                        document.repository,
                        generation,
                        &ids,
                        &mut reused,
                        &mut || true,
                    )
                    .unwrap();
                    assert_eq!(derived_id, mapped_id);
                    assert_eq!(reused_id, derived_id);
                }
                assert_eq!(reused, derived);
                let counts = [
                    reused.occurrences.len(),
                    reused.relations.len(),
                    reused.provenance.len(),
                    reused.source_mappings.len(),
                    reused.coverage_records.len(),
                    reused.skipped_regions.len(),
                    reused.diagnostics.len(),
                    reused.extensions.len(),
                ];
                for (seen, count) in exercised.iter_mut().zip(counts) {
                    *seen |= count > 0;
                }
            }
        }
        assert!(
            exercised.into_iter().all(|seen| seen),
            "every fact category must be exercised"
        );
    }

    #[test]
    fn mapped_identity_avoids_reencoding_and_requires_a_complete_map() {
        let id = FactId::from_bytes([31; 20]);
        let mut called = false;
        assert_eq!(
            TypedFactIdentity::Reuse(id)
                .resolve(|| {
                    called = true;
                    Err(crate::FactIdentityRecipeError)
                })
                .unwrap(),
            id
        );
        assert!(!called);
        let document = fixture_with_lexical_extension();
        let locations = fact_locations(&document, &mut || true).unwrap();
        let missing_ids = FactIdMap::new(&locations).unwrap();
        let mut scratch = NormalizedIrDocument::empty(document.repository, GENERATION_NEUTRAL_ID);
        assert!(matches!(
            hash_rebound_fact(
                FactLocation::Occurrence(0),
                &document,
                &missing_ids,
                &mut scratch,
                &mut LogicalProjectionHashers::new(),
                &mut || true,
            ),
            Err(NormalizedRebindError::IdentityRecipe)
        ));
        let ids = derive_fact_id_map(&document, GENERATION_NEUTRAL_ID, || true).unwrap();
        assert!(matches!(
            hash_rebound_fact(
                FactLocation::Occurrence(0),
                &document,
                &ids,
                &mut scratch,
                &mut LogicalProjectionHashers::new(),
                &mut || false,
            ),
            Err(NormalizedRebindError::Interrupted)
        ));
        assert!(scratch.occurrences.is_empty());
    }

    #[test]
    fn streamed_logical_digests_match_the_canonical_materialized_projection() {
        let (original, _, _) = fixture_with_identity_extensions();
        let streamed = canonical_generation_neutral_digests(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("streamed logical digests build");
        let materialized = CanonicalGenerationNeutralDocument::new(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("canonical neutral document builds");
        let materialized_digests = canonical_generation_neutral_digests(
            &materialized.document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("materialized logical digests build");
        assert_eq!(streamed, materialized_digests);

        let proof = CanonicalNormalizedIrDocument::new(
            original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("canonical proof builds");
        assert_eq!(
            proof
                .generation_neutral_digests(|| true)
                .expect("proof-bound logical digests build"),
            streamed
        );
        assert!(matches!(
            proof.generation_neutral_digests(|| false),
            Err(NormalizedRebindError::Interrupted)
        ));
    }

    #[test]
    fn streamed_projection_preserves_fixture_digest_contract() {
        let document = fixture_with_lexical_extension();
        let digests = canonical_generation_neutral_digests(
            &document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || true,
        )
        .expect("fixture projection succeeds");
        assert_eq!(
            [
                digests.complete().to_string(),
                digests.coverage().to_string(),
                digests.provenance().to_string(),
                digests.stable_identities().to_string(),
            ],
            [
                "b3_rj4o37tgnne3vmxchwoxaadplkj3f4eei7jnmy7a5nlirfbjbxeim2mzsa",
                "b3_zjg5eeok2zy3zkuyrwhyqacenn2ir6aeehkypuyylmlra44clpotpzqcba",
                "b3_766ftbghicojlesy5z5cxig5lel2xeaoeyymuetst3aguh52f526uyqliu",
                "b3_32gcbuys2zpmuwe4norymkhu5yzotmugctbktsz4pdy2ioj2uzkmh5m7oq",
            ]
        );
    }

    #[test]
    fn rebind_preserves_explicit_normalized_version_and_logical_digest() {
        for version in [
            crate::NormalizedIrVersion::V1_2,
            crate::NormalizedIrVersion::V1_3,
            crate::NormalizedIrVersion::V1_4,
            crate::NormalizedIrVersion::V1_5,
            crate::NormalizedIrVersion::V1_6,
        ] {
            let (mut original, _, _) = fixture_with_identity_extensions();
            original.version = version;
            let limits = IrLimits::default();
            let extensions = ExtensionSupport::default();
            let rebound = rebind_document(
                original.clone(),
                GenerationId::from_bytes([91; 20]),
                &limits,
                &extensions,
            )
            .expect("versioned document rebinds");
            assert_eq!(rebound.version, original.version);
            let digest = |document: &NormalizedIrDocument| {
                canonical_generation_neutral_digests(document, &limits, &extensions, || true)
                    .expect("versioned logical projection succeeds")
            };
            assert_eq!(digest(&original), digest(&rebound));
            let neutral = CanonicalGenerationNeutralDocument::new(&original, &limits, &extensions)
                .expect("materialized neutral projection succeeds");
            assert_eq!(neutral.document.version, original.version);
            assert_eq!(digest(&original), digest(&neutral.document));
            let versioned_digest = digest(&original);
            original.version = crate::NormalizedIrVersion::V1_1;
            assert_ne!(versioned_digest, digest(&original));
        }
    }

    #[test]
    fn extraction_rebinds_both_snapshots_without_turning_dependency_into_offsets() {
        let mut original = fixture_with_lexical_extension();
        original.extensions.clear();
        original.version = crate::NormalizedIrVersion::V1_6;
        let mut container = original.files[0].clone();
        container.id = FileId::from_bytes([246; 20]);
        container.path = "source.container".to_owned();
        container.path_locator = None;
        container.content_hash = rootlight_ids::content_hash(b"original container");
        container.byte_length = 4096;
        let origin = SourceRef::new(
            original.repository,
            original.generation,
            crate::SourceSpan::new(container.id, 0, container.byte_length).unwrap(),
            container.content_hash,
            None,
        );
        container.evidence.source = Some(origin.clone());
        original.files.push(container);
        original.source_mappings = vec![crate::SourceMappingRecord {
            id: FactId::from_bytes([247; 20]),
            repository: original.repository,
            generation: original.generation,
            from: original.files[0].evidence.source.clone().unwrap(),
            to: origin.clone(),
            kind: crate::SourceMappingKind::ExtractedFromContainer,
            provenance: original.provenance[0].id,
            evidence: FactEvidence {
                source: Some(origin),
                derivation: Vec::new(),
            },
        }];
        let generation = GenerationId::from_bytes([248; 20]);
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let rebound = rebind_document(original.clone(), generation, &limits, &support).unwrap();
        assert_eq!(rebound.version, original.version);
        let before = &original.source_mappings[0];
        let after = &rebound.source_mappings[0];
        assert_ne!(before.id, after.id);
        assert_eq!(after.kind, before.kind);
        for (old, new) in [(&before.from, &after.from), (&before.to, &after.to)] {
            assert_eq!(new.generation(), generation);
            assert_eq!(new.span(), old.span());
            assert_eq!(new.content_hash(), old.content_hash());
        }
        assert_eq!(
            canonical_generation_neutral_digests(&original, &limits, &support, || true).unwrap(),
            canonical_generation_neutral_digests(&rebound, &limits, &support, || true).unwrap()
        );
    }

    #[test]
    fn rebind_rewrites_complete_fact_graph_and_builtin_lexical_envelope() {
        let original = fixture_with_lexical_extension();
        let old_ids = fact_ids(&original);
        let generation = GenerationId::from_bytes([92; 20]);
        let rebound = CanonicalNormalizedFileChunk::new(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("chunk builds")
        .rebind(
            generation,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("chunk rebinds");

        validate_ir_document(&rebound, &IrLimits::default(), &ExtensionSupport::default())
            .expect("rebound document remains valid");
        assert_eq!(rebound.generation, generation);
        assert!(
            rebound
                .files
                .iter()
                .all(|record| record.generation == generation)
        );
        assert!(
            rebound
                .entities
                .iter()
                .all(|record| record.generation == generation)
        );
        assert!(
            fact_ids(&rebound).iter().all(|id| !old_ids.contains(id)),
            "every generation-derived fact identity must change"
        );
        let current_ids = fact_ids(&rebound);
        for evidence in rebound
            .files
            .iter()
            .map(|record| &record.evidence)
            .chain(rebound.entities.iter().map(|record| &record.evidence))
            .chain(rebound.occurrences.iter().map(|record| &record.evidence))
            .chain(rebound.relations.iter().map(|record| &record.evidence))
            .chain(
                rebound
                    .source_mappings
                    .iter()
                    .map(|record| &record.evidence),
            )
            .chain(
                rebound
                    .coverage_records
                    .iter()
                    .map(|record| &record.evidence),
            )
            .chain(
                rebound
                    .skipped_regions
                    .iter()
                    .map(|record| &record.evidence),
            )
            .chain(rebound.diagnostics.iter().map(|record| &record.evidence))
            .chain(rebound.extensions.iter().map(|record| &record.evidence))
        {
            assert_evidence_rebound(evidence, generation, &current_ids, &old_ids);
        }
        for provenance in &rebound.provenance {
            for reference in &provenance.derivation_parents {
                if let FactRef::Fact(id) = reference {
                    assert!(current_ids.contains(id));
                    assert!(!old_ids.contains(id));
                }
            }
        }
        let occurrence_ids = rebound
            .occurrences
            .iter()
            .map(|record| record.id)
            .collect::<BTreeSet<_>>();
        assert!(rebound.relations.iter().all(|relation| {
            [relation.subject, relation.object]
                .into_iter()
                .filter_map(|endpoint| match endpoint {
                    RelationEndpoint::Occurrence(id) => Some(id),
                    _ => None,
                })
                .all(|id| occurrence_ids.contains(&id))
        }));
        let lexical = rebound
            .extensions
            .iter()
            .find(|extension| extension.namespace == LEXICAL_EXTENSION_NAMESPACE)
            .expect("lexical extension survives");
        let lexical_evidence =
            decode_lexical_evidence_envelope(lexical).expect("rebound lexical envelope validates");
        let FactRef::Fact(lexical_subject) = lexical_evidence.subject() else {
            panic!("lexical subject remains fact-bound");
        };
        assert!(occurrence_ids.contains(&lexical_subject));
        assert!(!old_ids.contains(&lexical_subject));
        assert_eq!(lexical.generation, generation);
        assert_eq!(
            lexical
                .evidence
                .source
                .as_ref()
                .expect("lexical source survives")
                .generation(),
            generation
        );
        assert!(rebound.provenance.iter().all(|record| {
            record
                .input_sources
                .iter()
                .chain(&record.evidence_sources)
                .all(|source| source.generation() == generation)
        }));
    }

    #[test]
    fn summary_batch_rebinds_child_subjects_and_neutral_digest() {
        let mut original = fixture_with_lexical_extension();
        let occurrence = &original.occurrences[0];
        let children = ["first comment", "second comment"]
            .into_iter()
            .map(|text| {
                let evidence = LexicalEvidenceV1::from_complete_text(
                    LexicalEvidenceKind::CommentSummary,
                    FactRef::Fact(occurrence.id),
                    LexicalEvidenceFormat::PlainText,
                    text,
                )
                .unwrap();
                new_lexical_evidence_envelope(
                    original.repository,
                    original.generation,
                    occurrence.provenance,
                    occurrence.source.clone(),
                    &evidence,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        original.extensions = vec![new_lexical_summary_batch_envelope(&children).unwrap()];
        let original = canonical_preserving_extensions(
            original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let generation = GenerationId::from_bytes([93; 20]);
        let rebound = rebind_document(
            original.clone(),
            generation,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let batch = &rebound.extensions[0];
        let children = decode_lexical_summary_batch_envelope(batch).unwrap();
        assert_eq!(children.len(), 2);
        assert_ne!(batch.id, original.extensions[0].id);
        assert!(children.iter().all(|child| {
            child.generation == generation
                && child.evidence.derivation == [FactRef::Fact(rebound.occurrences[0].id)]
        }));
        assert_eq!(
            canonical_generation_neutral_digests(
                &original,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || true,
            )
            .unwrap(),
            canonical_generation_neutral_digests(
                &rebound,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || true,
            )
            .unwrap()
        );
    }

    fn document_with_signature_batch() -> NormalizedIrDocument {
        let mut original = fixture_with_lexical_extension();
        let entity = &original.entities[0];
        let children = ["fn first(value: usize)", "fn second(value: usize)"]
            .into_iter()
            .map(|text| {
                let evidence = LexicalEvidenceV1::from_complete_text(
                    LexicalEvidenceKind::Signature,
                    FactRef::Entity(entity.id),
                    LexicalEvidenceFormat::SourceText,
                    text,
                )
                .unwrap();
                new_lexical_evidence_envelope(
                    original.repository,
                    original.generation,
                    entity.provenance,
                    entity.evidence.source.clone().unwrap(),
                    &evidence,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        original.extensions = vec![crate::new_lexical_signature_batch_envelope(&children).unwrap()];
        original
    }

    #[test]
    fn signature_batch_verification_is_bound_to_the_immutable_document() {
        let support = ExtensionSupport {
            unknown_noncritical: UnknownNoncriticalExtensionPolicy::Preserve,
            ..ExtensionSupport::default()
        };
        let original = document_with_signature_batch();
        let document =
            CanonicalNormalizedIrDocument::new(original.clone(), &IrLimits::default(), &support)
                .unwrap();
        let envelope = &original.extensions[0];
        let (expected, members) = crate::VerifiedSignatureBatch::read(envelope, || true).unwrap();
        let payloads = expected.payloads().unwrap();
        let mut checkpoints = 0;
        assert!(matches!(
            document.read_signature_batch(0, || {
                checkpoints += 1;
                checkpoints < 3
            }),
            Err(crate::LexicalExtensionError::Interrupted)
        ));
        assert_eq!(
            document
                .last_verified_signature_batch
                .load(Ordering::Relaxed),
            usize::MAX
        );
        for _ in 0..2 {
            let (batch, observed) = document.read_signature_batch(0, || true).unwrap();
            assert_eq!(observed, members);
            assert_eq!(batch.payloads().unwrap(), payloads);
        }
        assert!(matches!(
            document.read_signature_batch(0, || false),
            Err(crate::LexicalExtensionError::Interrupted)
        ));
        assert_eq!(document.clone(), document);

        let mut changed = original;
        changed.extensions[0].payload = changed.extensions[0]
            .payload
            .replace("fn first", "fn other");
        let changed =
            CanonicalNormalizedIrDocument::new(changed, &IrLimits::default(), &support).unwrap();
        assert!(changed.read_signature_batch(0, || true).is_err());
    }

    #[test]
    fn signature_batch_rebinds_every_child_and_preserves_generation_neutral_digest() {
        let original = document_with_signature_batch();
        let original = canonical_preserving_extensions(
            original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let generation = GenerationId::from_bytes([94; 20]);
        let rebound = rebind_document(
            original.clone(),
            generation,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        let children =
            crate::decode_lexical_signature_batch_envelope(&rebound.extensions[0]).unwrap();
        assert_eq!(children.len(), 2);
        assert_ne!(rebound.extensions[0].id, original.extensions[0].id);
        assert!(children.iter().all(|child| child.generation == generation
            && child.evidence.source.as_ref().unwrap().generation() == generation
            && child.evidence.derivation == [FactRef::Entity(rebound.entities[0].id)]));
        assert_eq!(
            canonical_generation_neutral_digests(
                &original,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || true
            )
            .unwrap(),
            canonical_generation_neutral_digests(
                &rebound,
                &IrLimits::default(),
                &ExtensionSupport::default(),
                || true
            )
            .unwrap()
        );
    }

    #[test]
    fn rebind_reconstructs_file_and_symbol_identity_envelopes() {
        let (original, expected_file_claim, expected_symbol_claim) =
            fixture_with_identity_extensions();
        let original_file = original
            .extensions
            .iter()
            .find(|extension| extension.namespace == FILE_IDENTITY_CLAIM_NAMESPACE)
            .expect("file identity envelope exists");
        let original_symbol = original
            .extensions
            .iter()
            .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
            .expect("symbol identity envelope exists");
        let generation = GenerationId::from_bytes([93; 20]);
        let rebound = CanonicalNormalizedFileChunk::new(
            &original,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("identity chunk builds")
        .rebind(
            generation,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("identity chunk rebinds");

        let rebound_file = rebound
            .extensions
            .iter()
            .find(|extension| extension.namespace == FILE_IDENTITY_CLAIM_NAMESPACE)
            .expect("file identity envelope survives");
        let rebound_symbol = rebound
            .extensions
            .iter()
            .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
            .expect("symbol identity envelope survives");
        assert_eq!(
            decode_file_identity_claim_envelope(rebound_file)
                .expect("rebound file identity envelope decodes"),
            expected_file_claim
        );
        assert_eq!(
            decode_symbol_identity_claim_envelope(rebound_symbol)
                .expect("rebound symbol identity envelope decodes"),
            expected_symbol_claim
        );
        for (previous, current) in [
            (original_file, rebound_file),
            (original_symbol, rebound_symbol),
        ] {
            assert_ne!(current.id, previous.id);
            assert_ne!(current.provenance, previous.provenance);
            assert_eq!(current.generation, generation);
            let source = current
                .evidence
                .source
                .as_ref()
                .expect("identity envelope retains direct source");
            assert_eq!(source.generation(), generation);
            assert!(
                rebound
                    .provenance
                    .iter()
                    .any(|record| record.id == current.provenance)
            );
        }
        assert_eq!(
            decode_file_identity_claim_envelope(rebound_file)
                .expect("file claim remains stable")
                .file,
            expected_file_claim.file
        );
        assert_eq!(
            decode_symbol_identity_claim_envelope(rebound_symbol)
                .expect("symbol claim remains stable")
                .symbol,
            expected_symbol_claim.symbol
        );
    }

    #[test]
    fn rebind_migrates_legacy_symbol_claim_to_current_encoding() {
        #[derive(Serialize)]
        struct LegacyCompactSymbolClaim<'a> {
            symbol: rootlight_ids::SymbolId,
            repository: rootlight_ids::RepositoryId,
            language: &'a str,
            kind: EntityKind,
            container: Option<ContainerRef>,
            container_identity: String,
            declared_identity: &'a str,
            signature_discriminator: String,
            build_context_discriminator: String,
        }

        let (mut current, expected_file_claim, expected_symbol_claim) =
            fixture_with_identity_extensions();
        let current_symbol = current
            .extensions
            .iter()
            .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
            .expect("current symbol envelope exists")
            .clone();
        assert_eq!(current_symbol.version, "1.3");
        current.entities[0]
            .evidence
            .derivation
            .push(FactRef::Fact(current_symbol.id));
        let source = current_symbol
            .evidence
            .source
            .as_ref()
            .expect("current symbol retains direct source");
        let generation = GenerationId::from_bytes([95; 20]);
        let expected_source = SourceRef::new(
            source.repository(),
            generation,
            source.span(),
            source.content_hash(),
            source.line_hint(),
        );
        let limits = IrLimits::default();
        let extensions = ExtensionSupport::default();
        let migrate = |document: &NormalizedIrDocument| {
            CanonicalNormalizedFileChunk::new(document, &limits, &extensions)
                .expect("identity document normalizes")
                .rebind(generation, &limits, &extensions)
                .expect("identity document rebinds")
        };
        let migrated_current = migrate(&current);
        let digest = |document: &NormalizedIrDocument| {
            canonical_generation_neutral_digests(document, &limits, &extensions, || true)
                .expect("migrated identity document has a logical projection")
        };
        // Legacy wire fields and discriminator prefixes are assembled independently
        // so a new production writer cannot silently turn these into current fixtures.
        let discriminator = |bytes: &[u8]| match std::str::from_utf8(bytes) {
            Ok(text) => format!("u:{text}"),
            Err(_) => format!(
                "h:{}",
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
        };
        let compact = LegacyCompactSymbolClaim {
            symbol: expected_symbol_claim.symbol,
            repository: expected_symbol_claim.repository,
            language: &expected_symbol_claim.language,
            kind: expected_symbol_claim.kind,
            container: expected_symbol_claim.container,
            container_identity: discriminator(&expected_symbol_claim.container_identity),
            declared_identity: &expected_symbol_claim.declared_identity,
            signature_discriminator: discriminator(&expected_symbol_claim.signature_discriminator),
            build_context_discriminator: discriminator(
                &expected_symbol_claim.build_context_discriminator,
            ),
        };
        let legacy_payloads = [
            (
                "1.0",
                serde_json::to_string(&expected_symbol_claim)
                    .expect("legacy structured claim encodes canonically"),
            ),
            (
                "1.1",
                serde_json::to_string(&compact).expect("legacy compact claim encodes canonically"),
            ),
            (
                "1.2",
                serde_json::to_string(&(
                    compact.language,
                    compact.kind,
                    compact.container,
                    &compact.container_identity,
                    compact.declared_identity,
                    &compact.signature_discriminator,
                    &compact.build_context_discriminator,
                ))
                .expect("legacy positional claim encodes canonically"),
            ),
        ];
        let mut input_carriers = BTreeSet::from([current_symbol.id]);
        for (version, payload) in legacy_payloads {
            let mut legacy = current.clone();
            let legacy_symbol = legacy
                .extensions
                .iter_mut()
                .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
                .expect("legacy symbol envelope exists");
            legacy_symbol.version = version.to_owned();
            legacy_symbol.payload = payload;
            let mut envelope_value =
                serde_json::to_value(&*legacy_symbol).expect("legacy envelope encodes");
            assert!(
                envelope_value
                    .as_object_mut()
                    .expect("legacy envelope is an object")
                    .remove("id")
                    .is_some()
            );
            legacy_symbol.id = rootlight_ids::derive_fact(
                "rootlight.identity-claim-envelope/v1",
                &serde_json::to_vec(&envelope_value).expect("legacy envelope recipe encodes"),
            )
            .id();
            assert!(input_carriers.insert(legacy_symbol.id));
            assert_eq!(
                decode_symbol_identity_claim_envelope(legacy_symbol)
                    .expect("canonical legacy symbol claim decodes before migration"),
                expected_symbol_claim
            );
            legacy.entities[0].evidence.derivation = vec![FactRef::Fact(legacy_symbol.id)];
            let migrated_legacy = migrate(&legacy);
            assert_eq!(migrated_legacy, migrated_current);
            assert_eq!(digest(&migrated_legacy), digest(&migrated_current));

            for document in [&migrated_legacy, &migrated_current] {
                assert_eq!(document.generation, generation);
                assert_eq!(document.files[0].id, expected_file_claim.file);
                assert_eq!(document.entities[0].id, expected_symbol_claim.symbol);
                let file = document
                    .extensions
                    .iter()
                    .find(|extension| extension.namespace == FILE_IDENTITY_CLAIM_NAMESPACE)
                    .expect("file claim survives migration");
                let symbol = document
                    .extensions
                    .iter()
                    .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
                    .expect("symbol claim survives migration");
                assert_eq!(file.version, "1.0");
                assert_eq!(symbol.version, "1.3");
                assert_eq!(
                    document.entities[0].evidence.derivation,
                    [FactRef::Fact(symbol.id)]
                );
                assert_eq!(
                    decode_file_identity_claim_envelope(file).expect("migrated file claim decodes"),
                    expected_file_claim
                );
                assert_eq!(
                    decode_symbol_identity_claim_envelope(symbol)
                        .expect("migrated symbol claim decodes"),
                    expected_symbol_claim
                );
                assert_eq!(
                    file.evidence.derivation,
                    [FactRef::File(expected_file_claim.file)]
                );
                assert_eq!(
                    symbol.evidence.derivation,
                    [FactRef::Entity(expected_symbol_claim.symbol)]
                );
                for envelope in [file, symbol] {
                    assert_eq!(envelope.generation, generation);
                    assert_eq!(envelope.evidence.source.as_ref(), Some(&expected_source));
                    assert!(document.provenance.iter().any(|provenance| {
                        provenance.id == envelope.provenance && provenance.generation == generation
                    }));
                }
            }
        }
    }

    #[test]
    fn symbol_claim_rebind_preserves_decoder_interruptions() {
        let (document, _, _) = fixture_with_identity_extensions();
        let symbol = document
            .extensions
            .iter()
            .find(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
            .expect("symbol envelope exists");
        let ids = FactIdMap {
            entries: vec![(symbol.provenance, Some(symbol.provenance))],
        };
        let generation = GenerationId::from_bytes([96; 20]);
        let mut checkpoints = 0;
        let rebound = rebind_extension(
            symbol.clone(),
            document.repository,
            generation,
            &ids,
            &mut || {
                checkpoints += 1;
                true
            },
        )
        .expect("symbol envelope rebinds with accepting checkpoints");
        assert!(checkpoints >= 3);
        assert_eq!(rebound.generation, generation);
        for cutoff in 1..=checkpoints {
            let mut observed = 0;
            assert_eq!(
                rebind_extension(
                    symbol.clone(),
                    document.repository,
                    generation,
                    &ids,
                    &mut || {
                        observed += 1;
                        observed < cutoff
                    },
                ),
                Err(NormalizedRebindError::Interrupted)
            );
            assert_eq!(observed, cutoff);
        }
        let mut malformed = symbol.clone();
        malformed.payload = "{}".to_owned();
        assert_eq!(
            rebind_extension(
                malformed,
                document.repository,
                generation,
                &ids,
                &mut || true,
            ),
            Err(NormalizedRebindError::IdentityRecipe)
        );
    }

    #[test]
    fn cycles_and_opaque_extensions_refuse_chunk_reuse() {
        let mut opaque = fixture_with_lexical_extension();
        opaque.extensions[0].namespace = "dev.rootlight.opaque".to_owned();
        assert!(matches!(
            CanonicalNormalizedFileChunk::new(
                &opaque,
                &IrLimits::default(),
                &ExtensionSupport::default()
            ),
            Err(NormalizedRebindError::UnsupportedExtension)
        ));

        let mut cyclic = fixture_with_lexical_extension();
        let occurrence = cyclic.occurrences[0].id;
        let relation = cyclic.relations[0].id;
        cyclic.occurrences[0]
            .evidence
            .derivation
            .push(FactRef::Fact(relation));
        cyclic.relations[0]
            .evidence
            .derivation
            .push(FactRef::Fact(occurrence));
        assert!(matches!(
            CanonicalNormalizedFileChunk::new(
                &cyclic,
                &IrLimits::default(),
                &ExtensionSupport::default()
            ),
            Err(NormalizedRebindError::CyclicFactReferences)
        ));
    }

    #[test]
    fn codeowners_program_rebind_preserves_order_invalid_lines_and_source_ownership() {
        let text = "cache/ @Owner\n!bad @user\ncache/ @Owner\nclear/\n";
        let repository = rootlight_ids::RepositoryId::from_bytes([71; 16]);
        let generation = GenerationId::from_bytes([72; 20]);
        let file = FileId::from_bytes([73; 20]);
        let owner = crate::SourceSpan::new(file, 0, text.len().try_into().unwrap()).unwrap();
        let source = SourceRef::new(
            repository,
            generation,
            owner,
            rootlight_ids::content_hash(text.as_bytes()),
            None,
        );
        let program = crate::CodeownersProgram::from_source(source, text).unwrap();
        let provenance = FactId::from_bytes([74; 20]);
        let envelope = new_codeowners_program_envelope(provenance, &program).unwrap();
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.extensions.push(envelope.clone());
        require_supported_extensions_with_checkpoint(&document, &mut || true).unwrap();
        let next_provenance = FactId::from_bytes([75; 20]);
        let ids = FactIdMap {
            entries: vec![(provenance, Some(next_provenance))],
        };
        let next_generation = GenerationId::from_bytes([76; 20]);
        let rebound = rebind_extension(
            envelope.clone(),
            repository,
            next_generation,
            &ids,
            &mut || true,
        )
        .unwrap();
        let decoded = decode_codeowners_program_envelope(&rebound).unwrap();
        assert_eq!(decoded.rules(), program.rules());
        assert_eq!(decoded.invalid_lines(), program.invalid_lines());
        assert_eq!(decoded.text(), text);
        assert_eq!(decoded.source().span().file(), file);
        assert_eq!(
            decoded.source().content_hash(),
            program.source().content_hash()
        );
        assert_eq!(decoded.source().generation(), next_generation);
        assert_eq!(rebound.provenance, next_provenance);
        assert_ne!(rebound.id, envelope.id);
        let neutral = rebind_extension(
            envelope.clone(),
            repository,
            GENERATION_NEUTRAL_ID,
            &ids,
            &mut || true,
        )
        .unwrap();
        assert_eq!(
            decode_codeowners_program_envelope(&neutral)
                .unwrap()
                .source()
                .generation(),
            GENERATION_NEUTRAL_ID
        );
        let mut forged = envelope;
        forged.payload.push(' ');
        assert!(
            rebind_extension(forged, repository, next_generation, &ids, &mut || true,).is_err()
        );
    }
}
