//! Compact v5 source authority, pinned by the atomic generation manifest.
//! Legacy generations retain their original complete recovery requirements.

use super::*;
use crate::current_cancellation;
use rootlight_discovery::{
    EditorConfigDiscovery, EditorConfigEvidenceError, MAX_EDITORCONFIG_EVIDENCE_BYTES,
};
use rootlight_ir::SourceMappingKind;
use rootlight_source::{SourceAuthorityError, VerifiedSourceAuthority};
use rootlight_storage::{GenerationContractVersion, GenerationResource};
use serde::ser::{SerializeSeq, SerializeStruct};
use std::io::Write;
const SCHEMA: &str = "rootlight.source-authority/1";

const FILENAME: &str = "source-authority.json";
const MAX_BYTES: u64 = crate::source_generation::MAX_SOURCE_AUTHORITY_BYTES;
const EDITORCONFIG_FILENAME: &str = "editorconfig-evidence.bin";

struct AuthorityWriter<W> {
    inner: W,
    bytes: u64,
    digest: blake3::Hasher,
    maximum_bytes: u64,
    failure: Option<FirstSliceError>,
}

impl<W> AuthorityWriter<W> {
    fn new(inner: W, maximum_bytes: u64) -> Self {
        Self {
            inner,
            bytes: 0,
            digest: blake3::Hasher::new(),
            maximum_bytes,
            failure: None,
        }
    }

    fn fail(&mut self, error: FirstSliceError) -> std::io::Error {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
        std::io::Error::other("source authority write failed")
    }

    fn serialization_error(
        &mut self,
        error: SourceAuthorityError,
        cancellation: &Cancellation,
    ) -> FirstSliceError {
        if let Err(error) = check_cancellation(cancellation) {
            return error;
        }
        self.failure
            .take()
            .unwrap_or_else(|| authority_error(error, cancellation))
    }
}

impl<W: std::io::Write> std::io::Write for AuthorityWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let increment =
            u64::try_from(bytes.len()).map_err(|_| self.fail(FirstSliceError::Limits))?;
        let end = self
            .bytes
            .checked_add(increment)
            .ok_or_else(|| self.fail(FirstSliceError::Limits))?;
        if end > self.maximum_bytes {
            let observed = crate::source_generation::source_authority_memory_bytes(end)
                .map_err(|error| self.fail(error))?;
            let limit = crate::source_generation::source_authority_memory_bytes(self.maximum_bytes)
                .map_err(|error| self.fail(error))?;
            return Err(self.fail(FirstSliceError::ResourceLimit {
                resource: crate::FirstSliceResource::MemoryBytes,
                observed,
                limit,
            }));
        }
        self.inner
            .write_all(bytes)
            .map_err(|_| self.fail(FirstSliceError::Catalog))?;
        self.digest.update(bytes);
        self.bytes = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner
            .flush()
            .map_err(|_| self.fail(FirstSliceError::Catalog))
    }
}

fn export_for_write<W: Write>(
    generation: &IdentityVerifiedGeneration,
    writer: &mut AuthorityWriter<W>,
    context: &GenerationContext<'_>,
) -> Result<(), FirstSliceError> {
    export_source_authority(generation, writer, context)
        .map_err(|error| writer.serialization_error(error, context.cancellation()))
}

pub(super) fn manifest_source_layout(
    manifest: &DurableGenerationManifest,
) -> Result<DurableSourceLayout, FirstSliceError> {
    if manifest.editorconfig_evidence.is_some_and(|descriptor| {
        manifest.version != GENERATION_MANIFEST_VERSION
            || descriptor.bytes == 0
            || descriptor.bytes > u64::try_from(MAX_EDITORCONFIG_EVIDENCE_BYTES).unwrap_or(u64::MAX)
    }) {
        return Err(FirstSliceError::CatalogCorrupt);
    }
    match (manifest.version, manifest.source_authority) {
        (LEGACY_GENERATION_MANIFEST_VERSION..=RAW_CATALOG_GENERATION_MANIFEST_VERSION, None) => {}
        (GENERATION_MANIFEST_VERSION, Some(value))
            if value.bytes > 0 && value.bytes <= MAX_BYTES => {}
        _ => return Err(FirstSliceError::CatalogCorrupt),
    }
    source_storage_layout(manifest.version, manifest.source_storage)
}

pub(super) fn validate_for_verified(
    directory: &PrivateDirectory<'_>,
    manifest: &DurableGenerationManifest,
    generation: &IdentityVerifiedGeneration,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    manifest_source_layout(manifest)?;
    restore_editorconfig_evidence(directory, manifest, generation.metadata(), cancellation)?;
    let Some(descriptor) = manifest.source_authority else {
        return Ok(());
    };
    let bytes = directory
        .read_file_bounded_cancellable(OsStr::new(FILENAME), descriptor.bytes, cancellation)
        .map_err(map_private_read_error)?;
    if bytes.len() as u64 != descriptor.bytes || content_hash_bytes(&bytes) != descriptor.digest {
        return Err(FirstSliceError::CatalogCorrupt);
    }
    let mut expected = AuthorityWriter::new(std::io::sink(), MAX_BYTES);
    let context = GenerationContext::new(cancellation, GenerationBudget::default());
    export_source_authority(generation, &mut expected, &context)
        .map_err(|error| authority_error(error, cancellation))?;
    if expected.bytes != descriptor.bytes
        || ContentHash::from_bytes(*expected.digest.finalize().as_bytes()) != descriptor.digest
    {
        return Err(FirstSliceError::CatalogCorrupt);
    }
    Ok(())
}

fn authority_error(
    error: rootlight_source::SourceAuthorityError,
    cancellation: &Cancellation,
) -> FirstSliceError {
    if let Err(error) = check_cancellation(cancellation) {
        return error;
    }
    match error {
        rootlight_source::SourceAuthorityError::Memory => FirstSliceError::Retention,
        rootlight_source::SourceAuthorityError::Control(_) => FirstSliceError::BudgetExceeded,
        _ => FirstSliceError::CatalogCorrupt,
    }
}

fn require_editorconfig_commitment(
    manifest: &DurableGenerationManifest,
    metadata: GenerationMetadata,
) -> Result<(), FirstSliceError> {
    if manifest
        .editorconfig_evidence
        .map(|descriptor| descriptor.digest)
        != metadata.editorconfig_observation_hash()
    {
        return Err(FirstSliceError::CatalogCorrupt);
    }
    Ok(())
}

fn restore_editorconfig_evidence(
    directory: &PrivateDirectory<'_>,
    manifest: &DurableGenerationManifest,
    metadata: GenerationMetadata,
    cancellation: &Cancellation,
) -> Result<Option<EditorConfigDiscovery>, FirstSliceError> {
    require_editorconfig_commitment(manifest, metadata)?;
    let Some(descriptor) = manifest.editorconfig_evidence else {
        return Ok(None);
    };
    let encoded = directory
        .read_file_bounded_cancellable(
            OsStr::new(EDITORCONFIG_FILENAME),
            descriptor.bytes,
            cancellation,
        )
        .map_err(map_private_read_error)?;
    if u64::try_from(encoded.len()).ok() != Some(descriptor.bytes)
        || content_hash_bytes(&encoded) != descriptor.digest
    {
        return Err(FirstSliceError::CatalogCorrupt);
    }
    EditorConfigDiscovery::restore_evidence(&encoded, metadata.repository(), cancellation)
        .map(Some)
        .map_err(|error| editorconfig_error(error, cancellation))
}

pub(super) fn editorconfig_error(
    error: EditorConfigEvidenceError,
    cancellation: &Cancellation,
) -> FirstSliceError {
    if let Err(error) = check_cancellation(cancellation) {
        return error;
    }
    match error {
        EditorConfigEvidenceError::Write(_) => FirstSliceError::Catalog,
        EditorConfigEvidenceError::Invalid | EditorConfigEvidenceError::Cancelled(_) => {
            FirstSliceError::CatalogCorrupt
        }
    }
}

impl DurablePreparedGeneration {
    pub(crate) fn write_editorconfig_evidence(
        &self,
        generation: &IdentityVerifiedGeneration,
        evidence: &EditorConfigDiscovery,
        cancellation: &Cancellation,
    ) -> Result<u64, FirstSliceError> {
        let metadata = generation.metadata();
        if metadata.repository() != self.repository_id
            || metadata.generation() != self.generation
            || evidence.repository() != metadata.repository()
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let mut descriptor = self
            .editorconfig_evidence
            .lock()
            .map_err(|_| FirstSliceError::Catalog)?;
        if descriptor.is_some() {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let mut file = self
            .staging()
            .create_file(OsStr::new(EDITORCONFIG_FILENAME))
            .map_err(|_| FirstSliceError::Catalog)?;
        let limit =
            u64::try_from(MAX_EDITORCONFIG_EVIDENCE_BYTES).map_err(|_| FirstSliceError::Limits)?;
        let mut writer = AuthorityWriter::new(BufWriter::new(&mut file), limit);
        if let Err(error) = evidence.write_evidence(&mut writer, cancellation) {
            return Err(writer
                .failure
                .take()
                .unwrap_or_else(|| editorconfig_error(error, cancellation)));
        }
        writer.flush().map_err(|_| FirstSliceError::Catalog)?;
        let value = DurableSidecarDescriptor {
            bytes: writer.bytes,
            digest: ContentHash::from_bytes(*writer.digest.finalize().as_bytes()),
        };
        if Some(value.digest) != metadata.editorconfig_observation_hash() {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        drop(writer);
        file.sync_all().map_err(|_| FirstSliceError::Catalog)?;
        self.account_staging_bytes(value.bytes)?;
        *descriptor = Some(value);
        Ok(value.bytes)
    }

    pub(crate) fn write_source_authority(
        &self,
        generation: &IdentityVerifiedGeneration,
        cancellation: &Cancellation,
    ) -> Result<u64, FirstSliceError> {
        if generation.metadata().repository() != self.repository_id
            || generation.metadata().generation() != self.generation
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let editorconfig_hash = self
            .editorconfig_evidence
            .lock()
            .map_err(|_| FirstSliceError::Catalog)?
            .map(|descriptor| descriptor.digest);
        if editorconfig_hash != generation.metadata().editorconfig_observation_hash() {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let mut descriptor = self
            .source_authority
            .lock()
            .map_err(|_| FirstSliceError::Catalog)?;
        if descriptor.is_some() {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let mut file = self
            .staging()
            .create_file(OsStr::new(FILENAME))
            .map_err(|_| FirstSliceError::Catalog)?;
        let mut writer = AuthorityWriter::new(BufWriter::new(&mut file), MAX_BYTES);
        let context = GenerationContext::new(cancellation, GenerationBudget::default());
        export_for_write(generation, &mut writer, &context)?;
        writer.flush().map_err(|_| FirstSliceError::Catalog)?;
        let value = DurableSidecarDescriptor {
            bytes: writer.bytes,
            digest: ContentHash::from_bytes(*writer.digest.finalize().as_bytes()),
        };
        drop(writer);
        file.sync_all().map_err(|_| FirstSliceError::Catalog)?;
        self.account_staging_bytes(value.bytes)?;
        *descriptor = Some(value);
        Ok(value.bytes)
    }
}

impl DurableCatalog {
    /// Visits the exact directory evidence of a previously verified generation.
    /// The transient reservation covers the decoded table throughout the visit.
    /// A live table also protects the selected generation from durable retirement
    /// while the caller reads its verified config sources.
    pub(crate) fn with_editorconfig_evidence<T>(
        &self,
        metadata: GenerationMetadata,
        cancellation: &Cancellation,
        consume: impl FnOnce(Option<&EditorConfigDiscovery>) -> Result<T, FirstSliceError>,
    ) -> Result<T, FirstSliceError> {
        check_cancellation(cancellation)?;
        if metadata.editorconfig_observation_hash().is_none() {
            return consume(None);
        }
        let repository = metadata.repository();
        let generation = metadata.generation();
        let repository_dir = PrivateDirectory::open(
            self.repositories.capability(),
            OsStr::new(&repository.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let directory = PrivateDirectory::open(
            repository_dir.capability(),
            OsStr::new(&generation.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        drop(repository_dir);
        let bytes = directory
            .read_file_bounded_cancellable(
                OsStr::new(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
                cancellation,
            )
            .map_err(map_private_read_error)?;
        let manifest: DurableGenerationManifest =
            serde_json::from_slice(&bytes).map_err(|_| FirstSliceError::CatalogCorrupt)?;
        manifest_source_layout(&manifest)?;
        if manifest.receipt.repository != repository || manifest.receipt.generation != generation {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let _reservation = self
            .generation_cache
            .as_ref()
            .map(|cache| {
                super::super::RestoredMemoryReservation::new(
                    Arc::clone(cache),
                    editorconfig_evidence_memory_bytes(manifest.editorconfig_evidence)?,
                    true,
                )
            })
            .transpose()?;
        // Admit the table before the fence so releasing the cache reservation
        // never acquires the cache mutex while retirement is held.
        let _retirement =
            self.retirement_fence
                .try_read()
                .map_err(|_| FirstSliceError::ResourceUnavailable {
                    resource: crate::FirstSliceResource::DurableCatalogAccess,
                })?;
        (move || {
            if self
                .source_authority_descriptor(repository, generation, cancellation)?
                .is_none()
            {
                return Err(FirstSliceError::GenerationNotFound);
            }
            let evidence =
                restore_editorconfig_evidence(&directory, &manifest, metadata, cancellation)?;
            consume(evidence.as_ref())
        })()
    }

    pub(crate) fn legacy_source_generation_parent(
        &self,
        repository: RepositoryId,
        generation: GenerationId,
        cancellation: &Cancellation,
    ) -> Result<Option<GenerationId>, FirstSliceError> {
        let repository_dir = PrivateDirectory::open(
            self.repositories.capability(),
            OsStr::new(&repository.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let directory = PrivateDirectory::open(
            repository_dir.capability(),
            OsStr::new(&generation.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let bytes = directory
            .read_file_bounded_cancellable(
                OsStr::new(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
                cancellation,
            )
            .map_err(map_private_read_error)?;
        let manifest: DurableGenerationManifest =
            serde_json::from_slice(&bytes).map_err(|_| FirstSliceError::CatalogCorrupt)?;
        manifest_source_layout(&manifest)?;
        if manifest.source_authority.is_some() {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        if manifest.receipt.repository != repository || manifest.receipt.generation != generation {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        Ok(manifest.receipt.parent)
    }
    pub(crate) fn source_authority_owner(
        &self,
        generation: GenerationId,
        cancellation: &Cancellation,
    ) -> Result<Option<RepositoryId>, FirstSliceError> {
        for name in private_entry_names(&self.repositories)? {
            check_cancellation(cancellation)?;
            let text = name.to_str().ok_or(FirstSliceError::CatalogCorrupt)?;
            let repository =
                RepositoryId::from_str(text).map_err(|_| FirstSliceError::CatalogCorrupt)?;
            if self
                .source_authority_descriptor(repository, generation, cancellation)?
                .is_some()
            {
                return Ok(Some(repository));
            }
        }
        Ok(None)
    }

    pub(crate) fn source_authority_descriptor(
        &self,
        repository: RepositoryId,
        generation: GenerationId,
        cancellation: &Cancellation,
    ) -> Result<Option<(u64, FirstSliceIndexReceipt)>, FirstSliceError> {
        let repository_dir = PrivateDirectory::open(
            self.repositories.capability(),
            OsStr::new(&repository.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let mut selected = false;
        for name in private_entry_names(&repository_dir)? {
            check_cancellation(cancellation)?;
            let text = name.to_str().ok_or(FirstSliceError::CatalogCorrupt)?;
            if let Some((sequence, candidate)) = parse_activation_name(text)
                && candidate == generation
            {
                read_activation_marker(&repository_dir, name, sequence, candidate)?;
                selected = true;
            }
        }
        if !selected {
            return Ok(None);
        }
        let directory = PrivateDirectory::open(
            repository_dir.capability(),
            OsStr::new(&generation.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let bytes = directory
            .read_file_bounded_cancellable(
                OsStr::new(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
                cancellation,
            )
            .map_err(map_private_read_error)?;
        let manifest: DurableGenerationManifest =
            serde_json::from_slice(&bytes).map_err(|_| FirstSliceError::CatalogCorrupt)?;
        manifest_source_layout(&manifest)?;
        if manifest.receipt.repository != repository || manifest.receipt.generation != generation {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        Ok(manifest
            .source_authority
            .map(|value| (value.bytes, manifest.receipt)))
    }

    pub(crate) fn restore_source_authority(
        &self,
        repository: RepositoryId,
        generation: GenerationId,
        cancellation: &Cancellation,
    ) -> Result<VerifiedSourceAuthority, FirstSliceError> {
        let repository_dir = PrivateDirectory::open(
            self.repositories.capability(),
            OsStr::new(&repository.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let directory = PrivateDirectory::open(
            repository_dir.capability(),
            OsStr::new(&generation.to_string()),
        )
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
        let encoded = directory
            .read_file_bounded_cancellable(
                OsStr::new(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
                cancellation,
            )
            .map_err(map_private_read_error)?;
        let manifest: DurableGenerationManifest =
            serde_json::from_slice(&encoded).map_err(|_| FirstSliceError::CatalogCorrupt)?;
        manifest_source_layout(&manifest)?;
        let descriptor = manifest
            .source_authority
            .ok_or(FirstSliceError::CatalogCorrupt)?;
        if manifest.receipt.repository != repository || manifest.receipt.generation != generation {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let bytes = directory
            .read_file_bounded_cancellable(OsStr::new(FILENAME), descriptor.bytes, cancellation)
            .map_err(map_private_read_error)?;
        if bytes.len() as u64 != descriptor.bytes || content_hash_bytes(&bytes) != descriptor.digest
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let context = GenerationContext::new(cancellation, GenerationBudget::default());
        let authority = restore_authority(
            &bytes,
            repository,
            generation,
            manifest.receipt.parent,
            &context,
        )
        .map_err(|error| authority_error(error, cancellation))?;
        require_editorconfig_commitment(&manifest, authority.metadata())?;
        if authority.file_count() as u64 != manifest.receipt.indexed_files
            || authority.origin_count() as u64 != manifest.receipt.extracted_files
        {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        Ok(authority)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    contract_major: u16,
    contract_minor: u16,
    repository: RepositoryId,
    generation: GenerationId,
    #[serde(deserialize_with = "required_nullable")]
    parent: Option<GenerationId>,
    manifest_hash: ContentHash,
    configuration_hash: ContentHash,
    provider_set_hash: ContentHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    editorconfig_observation_hash: Option<ContentHash>,
}

impl From<GenerationMetadata> for Metadata {
    fn from(value: GenerationMetadata) -> Self {
        Self {
            contract_major: value.contract_version().major(),
            contract_minor: value.contract_version().minor(),
            repository: value.repository(),
            generation: value.generation(),
            parent: value.parent(),
            manifest_hash: value.manifest_hash(),
            configuration_hash: value.configuration_hash(),
            provider_set_hash: value.provider_set_hash(),
            editorconfig_observation_hash: value.editorconfig_observation_hash(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    claim: FileIdentityClaim,
    language: String,
    encoding: String,
    generated: bool,
    provenance: FactId,
    source: SourceRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    metadata: Metadata,
    files: Vec<Entry>,
    origins: Vec<(SourceRef, SourceRef)>,
    #[serde(deserialize_with = "required_nullable")]
    recovery: Option<rootlight_ir::AggregateSourceRecovery>,
}

fn restore_authority(
    encoded: &[u8],
    repository: RepositoryId,
    generation: GenerationId,
    parent: Option<GenerationId>,
    context: &GenerationContext<'_>,
) -> Result<VerifiedSourceAuthority, SourceAuthorityError> {
    context.check()?;
    let decoded = serde_json::from_slice::<Wire>(encoded);
    context.check()?;
    let wire = decoded.map_err(|_| SourceAuthorityError::Invalid)?;
    if wire.schema != SCHEMA
        || wire.metadata.repository != repository
        || wire.metadata.generation != generation
        || wire.metadata.parent != parent
    {
        return Err(SourceAuthorityError::Invalid);
    }
    let m = wire.metadata;
    let metadata = GenerationMetadata::new_for_contract(
        GenerationContractVersion::new(m.contract_major, m.contract_minor),
        repository,
        generation,
        parent,
        m.manifest_hash,
        m.configuration_hash,
        m.provider_set_hash,
    )
    .map_err(|_| SourceAuthorityError::Invalid)?
    .with_editorconfig_observation_hash(m.editorconfig_observation_hash);
    context.require(
        GenerationResource::Rows,
        u64::try_from(wire.files.len()).map_err(|_| SourceAuthorityError::Invalid)?,
    )?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(wire.files.len())
        .map_err(|_| SourceAuthorityError::Memory)?;
    for entry in wire.files {
        context.check()?;
        let relative = RelativePath::from_identity_bytes(&entry.claim.path_identity)
            .map_err(|_| SourceAuthorityError::Invalid)?;
        if relative.as_str() != entry.claim.path || entry.claim.repository != repository {
            return Err(SourceAuthorityError::Invalid);
        }
        let file = FileRecord {
            id: entry.claim.file,
            repository,
            generation,
            path: entry.claim.path.clone(),
            path_locator: Some(relative.to_locator()),
            content_hash: entry.claim.content_hash,
            byte_length: entry.claim.byte_length,
            language: entry.language,
            // Semantic containers retain `binary`; retrieval catalogs use raw `bytes`.
            encoding: if entry.encoding == "binary" {
                "bytes".to_owned()
            } else {
                entry.encoding
            },
            generated: entry.generated,
            provenance: entry.provenance,
            evidence: FactEvidence {
                source: Some(entry.source),
                derivation: Vec::new(),
            },
        };
        entries.push(
            SourceFileCatalogEntry::new(file, entry.claim)
                .map_err(|_| SourceAuthorityError::Invalid)?,
        );
    }
    VerifiedSourceAuthority::verify(metadata, entries, wire.origins, wire.recovery, context)
}

/// Streams a compact source artifact exclusively from a verified full generation.
///
/// Serialization borrows the semantic generation and materializes only one file
/// claim at a time. The destination must be a privately staged generation file.
///
/// # Errors
/// Preserves control failure and rejects incomplete metadata or output failure.
pub(super) fn export_source_authority(
    generation: &IdentityVerifiedGeneration,
    writer: &mut impl Write,
    context: &GenerationContext<'_>,
) -> Result<(), SourceAuthorityError> {
    struct Export<'a, 'c> {
        generation: &'a IdentityVerifiedGeneration,
        context: &'a GenerationContext<'c>,
    }
    struct Files<'a, 'c>(&'a Export<'a, 'c>);
    impl Serialize for Files<'_, '_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let generation = self.0.generation;
            let mut seq = serializer.serialize_seq(Some(generation.snapshot().file_count()))?;
            for extension in &generation.document().extensions {
                self.0.context.check().map_err(serde::ser::Error::custom)?;
                if extension.namespace != rootlight_ir::FILE_IDENTITY_CLAIM_NAMESPACE {
                    continue;
                }
                let claim = rootlight_ir::decode_file_identity_claim_envelope(extension)
                    .map_err(serde::ser::Error::custom)?;
                let file = generation
                    .snapshot()
                    .find_file(claim.file)
                    .ok_or_else(|| serde::ser::Error::custom("missing source file"))?;
                serialize_entry(&mut seq, file, claim)?;
            }
            for entry in generation.snapshot().source_files().entries() {
                self.0.context.check().map_err(serde::ser::Error::custom)?;
                serialize_entry(&mut seq, entry.file(), entry.identity_claim())?;
            }
            seq.end()
        }
    }
    fn serialize_entry<S: SerializeSeq>(
        seq: &mut S,
        file: &FileRecord,
        claim: FileIdentityClaim,
    ) -> Result<(), S::Error> {
        let source = file
            .evidence
            .source
            .clone()
            .ok_or_else(|| serde::ser::Error::custom("missing source evidence"))?;
        let relative = RelativePath::from_identity_bytes(&claim.path_identity)
            .map_err(serde::ser::Error::custom)?;
        if file.path_locator.as_ref() != Some(&relative.to_locator())
            || file.path != relative.as_str()
            || !file.evidence.derivation.is_empty()
        {
            return Err(serde::ser::Error::custom(
                "inconsistent source path or evidence",
            ));
        }
        seq.serialize_element(&EntryRef {
            claim: &claim,
            language: &file.language,
            encoding: &file.encoding,
            generated: file.generated,
            provenance: file.provenance,
            source,
        })
    }
    struct Origins<'a, 'c>(&'a Export<'a, 'c>);
    impl Serialize for Origins<'_, '_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(None)?;
            for mapping in &self.0.generation.document().source_mappings {
                self.0.context.check().map_err(serde::ser::Error::custom)?;
                if mapping.kind == SourceMappingKind::ExtractedFromContainer {
                    seq.serialize_element(&(&mapping.from, &mapping.to))?;
                }
            }
            for extension in &self.0.generation.document().extensions {
                self.0.context.check().map_err(serde::ser::Error::custom)?;
                if extension.namespace == rootlight_ir::AGGREGATE_SOURCE_ORIGIN_NAMESPACE {
                    seq.serialize_element(
                        &rootlight_ir::decode_aggregate_source_origin_envelope(extension)
                            .map_err(serde::ser::Error::custom)?,
                    )?;
                }
            }
            seq.end()
        }
    }
    impl Serialize for Export<'_, '_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut envelopes = self
                .generation
                .document()
                .extensions
                .iter()
                .filter(|value| {
                    value.namespace == rootlight_ir::AGGREGATE_SOURCE_RECOVERY_NAMESPACE
                });
            let recovery = envelopes
                .next()
                .map(rootlight_ir::decode_aggregate_source_recovery_envelope)
                .transpose()
                .map_err(serde::ser::Error::custom)?;
            if envelopes.next().is_some() {
                return Err(serde::ser::Error::custom("duplicate source recovery cause"));
            }
            serialize_authority_row(
                serializer,
                self.generation.metadata(),
                &Files(self),
                &Origins(self),
                &recovery,
            )
        }
    }
    context.check()?;
    let result = serde_json::to_writer(
        writer,
        &Export {
            generation,
            context,
        },
    );
    context.check()?;
    result.map_err(|_| SourceAuthorityError::Encoding)
}

#[derive(Serialize)]
struct EntryRef<'a> {
    claim: &'a FileIdentityClaim,
    language: &'a str,
    encoding: &'a str,
    generated: bool,
    provenance: FactId,
    source: SourceRef,
}

fn serialize_authority_row<S: serde::Serializer>(
    serializer: S,
    metadata: GenerationMetadata,
    files: &impl Serialize,
    origins: &impl Serialize,
    recovery: &Option<rootlight_ir::AggregateSourceRecovery>,
) -> Result<S::Ok, S::Error> {
    let mut row = serializer.serialize_struct("SourceAuthority", 5)?;
    row.serialize_field("schema", SCHEMA)?;
    row.serialize_field("metadata", &Metadata::from(metadata))?;
    row.serialize_field("files", files)?;
    row.serialize_field("origins", origins)?;
    row.serialize_field("recovery", recovery)?;
    row.end()
}

pub(super) const fn maximum_bytes() -> u64 {
    MAX_BYTES
}

pub(super) fn prospective_ordinary_bytes(
    metadata: GenerationMetadata,
    sources: &[super::restore_envelope::Source<'_>],
    cancellation: &Cancellation,
) -> Result<u64, FirstSliceError> {
    struct Prospective<'a> {
        metadata: GenerationMetadata,
        sources: &'a [super::restore_envelope::Source<'a>],
        cancellation: &'a Cancellation,
    }
    struct Files<'a>(&'a Prospective<'a>);
    impl Serialize for Files<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut sequence = serializer.serialize_seq(Some(self.0.sources.len()))?;
            for source in self.0.sources {
                self.0
                    .cancellation
                    .check()
                    .map_err(serde::ser::Error::custom)?;
                let span = SourceSpan::new(source.claim.file, 0, source.claim.byte_length)
                    .map_err(serde::ser::Error::custom)?;
                let hint = rootlight_ir::LineRange::new(u64::MAX, u64::MAX)
                    .map_err(serde::ser::Error::custom)?;
                // IDs have a fixed encoded width. A maximum-width optional hint
                // bounds ordinary whole-file evidence even when a producer adds
                // presentation lines; these model rows are never persisted.
                let row = EntryRef {
                    claim: source.claim,
                    language: source.language,
                    encoding: source.encoding,
                    generated: source.generated,
                    provenance: FactId::from_bytes([0; 20]),
                    source: SourceRef::new(
                        self.0.metadata.repository(),
                        self.0.metadata.generation(),
                        span,
                        source.claim.content_hash,
                        Some(hint),
                    ),
                };
                sequence.serialize_element(&row)?;
            }
            sequence.end()
        }
    }
    impl Serialize for Prospective<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serialize_authority_row(
                serializer,
                self.metadata,
                &Files(self),
                &Vec::<(SourceRef, SourceRef)>::new(),
                &None,
            )
        }
    }
    check_cancellation(cancellation)?;
    let mut writer = super::restore_envelope::Counter::new(cancellation);
    if serde_json::to_writer(
        &mut writer,
        &Prospective {
            metadata,
            sources,
            cancellation,
        },
    )
    .is_err()
    {
        return Err(current_cancellation(cancellation).unwrap_or(FirstSliceError::Limits));
    }
    check_cancellation(cancellation)?;
    Ok(writer.bytes)
}

#[cfg(test)]
mod editorconfig_tests {
    use super::*;
    use crate::FirstSliceService;
    use rootlight_discovery::{EditorConfigObservation, EditorConfigUnavailable};
    use rootlight_runtime::RuntimePaths;
    use std::fs;

    #[test]
    fn hidden_editorconfig_changes_generation_and_evidence_survives_reopen() {
        const ROOT_CONFIG: &[u8] = b"root = true\n[*]\nindent_size = 2\n";
        let current = std::env::current_dir().unwrap();
        let fixture = tempfile::tempdir_in(&current).unwrap();
        let storage = tempfile::tempdir_in(&current).unwrap();
        let paths = RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime"))
            .unwrap();
        paths.prepare_owner().unwrap();
        fs::create_dir(fixture.path().join("pkg")).unwrap();
        fs::write(fixture.path().join("pkg/example.md"), b"example\n").unwrap();
        fs::write(fixture.path().join(".gitignore"), b"/pkg/.editorconfig\n").unwrap();
        fs::write(fixture.path().join(".editorconfig"), ROOT_CONFIG).unwrap();
        let cancellation = Cancellation::new();
        let mut service =
            FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        let initial = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_eq!(
            service
                .index_repository(fixture.path(), &cancellation)
                .unwrap()
                .generation,
            initial.generation
        );
        let hidden = fixture.path().join("pkg/.editorconfig");
        fs::write(&hidden, b"[*]\nindent_size = unset\n").unwrap();
        let changed = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_ne!(initial.generation, changed.generation);
        assert_eq!(initial.indexed_files, changed.indexed_files);
        assert_eq!(
            service
                .index_repository(fixture.path(), &cancellation)
                .unwrap()
                .generation,
            changed.generation
        );
        drop(service);
        fs::remove_file(hidden).unwrap();

        let selection = RelativePath::parse(Path::new("pkg/example.md")).unwrap();
        let (cold, _restore) =
            FirstSliceService::open_durable_deferred(4, paths.state_dir()).unwrap();
        let cold_lease = cold
            .source_only_lease(changed.generation, &cancellation)
            .unwrap()
            .unwrap();
        let catalog = cold.durable.as_ref().unwrap();
        catalog
            .with_editorconfig_evidence(
                cold_lease.authority.metadata(),
                &cancellation,
                |evidence| {
                    assert!(catalog.retirement_fence.try_write().is_err());
                    let mut ancestry = evidence.unwrap().ancestry(&selection);
                    let Some(("", EditorConfigObservation::Admitted { file, content_hash })) =
                        ancestry.next()
                    else {
                        panic!("expected the root config's generation-bound source");
                    };
                    let config = cold_lease.authority.find_file(file).unwrap();
                    assert_eq!(config.content_hash, content_hash);
                    let source = catalog.read_source(
                        changed.repository,
                        changed.generation,
                        config,
                        &cancellation,
                    )?;
                    assert_eq!(source.content(), ROOT_CONFIG);
                    assert_eq!(
                        ancestry.last(),
                        Some((
                            "pkg",
                            EditorConfigObservation::Unavailable(EditorConfigUnavailable::Excluded)
                        ))
                    );
                    Ok(())
                },
            )
            .unwrap();
        drop(cold_lease);
        drop(cold);

        let mut reopened =
            FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        for (receipt, expected) in [
            (&initial, EditorConfigObservation::Absent),
            (
                &changed,
                EditorConfigObservation::Unavailable(EditorConfigUnavailable::Excluded),
            ),
        ] {
            let metadata = reopened.generation_metadata(receipt.generation).unwrap();
            reopened
                .durable
                .as_ref()
                .unwrap()
                .with_editorconfig_evidence(metadata, &cancellation, |evidence| {
                    assert_eq!(
                        evidence.unwrap().ancestry(&selection).last(),
                        Some(("pkg", expected))
                    );
                    Ok(())
                })
                .unwrap();
        }
        let restored = reopened
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_ne!(restored.generation, changed.generation);
        assert_eq!(
            reopened
                .generation_metadata(restored.generation)
                .unwrap()
                .editorconfig_observation_hash(),
            reopened
                .generation_metadata(initial.generation)
                .unwrap()
                .editorconfig_observation_hash(),
        );
    }
}

fn required_nullable<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(deserializer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_codec_rejects_missing_nullable_identity_and_impossible_origin_census() {
        let (_storage, _fixture, paths, receipt, reference, _) =
            super::super::source_only_tests::source_only_reopen_fixture();
        let path = paths
            .state_dir()
            .join("first-slice/repositories")
            .join(receipt.repository.to_string())
            .join(receipt.generation.to_string())
            .join(FILENAME);
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let cancellation = Cancellation::new();
        let context = GenerationContext::new(&cancellation, GenerationBudget::default());
        for field in ["parent", "recovery", "schema", "files", "origins"] {
            let mut value = original.clone();
            if field == "parent" {
                value["metadata"].as_object_mut().unwrap().remove(field);
            } else {
                value.as_object_mut().unwrap().remove(field);
            }
            assert!(
                restore_authority(
                    &serde_json::to_vec(&value).unwrap(),
                    receipt.repository,
                    receipt.generation,
                    receipt.parent,
                    &context
                )
                .is_err(),
                "missing {field}"
            );
        }
        let mut value = original.clone();
        value["schema"] = "rootlight.source-authority/2".into();
        assert!(
            restore_authority(
                &serde_json::to_vec(&value).unwrap(),
                receipt.repository,
                receipt.generation,
                receipt.parent,
                &context
            )
            .is_err()
        );
        let mut value = original.clone();
        value["origins"] =
            serde_json::to_value(vec![(reference.clone(), reference.clone()); 2]).unwrap();
        assert!(matches!(
            restore_authority(
                &serde_json::to_vec(&value).unwrap(),
                receipt.repository,
                receipt.generation,
                receipt.parent,
                &context
            ),
            Err(SourceAuthorityError::Invalid)
        ));
        let mut value = original.clone();
        value["metadata"]["generation"] =
            serde_json::to_value(GenerationId::from_bytes([99; 20])).unwrap();
        assert!(
            restore_authority(
                &serde_json::to_vec(&value).unwrap(),
                receipt.repository,
                receipt.generation,
                receipt.parent,
                &context
            )
            .is_err()
        );
        let mut value = original.clone();
        value["files"][0]["encoding"] = "binary".into();
        let restored = restore_authority(
            &serde_json::to_vec(&value).unwrap(),
            receipt.repository,
            receipt.generation,
            receipt.parent,
            &context,
        )
        .unwrap();
        let file = restored.find_file(reference.span().file()).unwrap();
        assert_eq!(file.encoding, "bytes");
        assert_eq!(file.evidence.source.as_ref(), Some(&reference));
        for encoding in ["unknown", "BINARY", "utf8", ""] {
            value["files"][0]["encoding"] = encoding.into();
            assert!(matches!(
                restore_authority(
                    &serde_json::to_vec(&value).unwrap(),
                    receipt.repository,
                    receipt.generation,
                    receipt.parent,
                    &context,
                ),
                Err(SourceAuthorityError::Invalid)
            ));
        }
        let mut value = original;
        value["files"][0]["claim"]["path"] = "foreign.rs".into();
        assert!(
            restore_authority(
                &serde_json::to_vec(&value).unwrap(),
                receipt.repository,
                receipt.generation,
                receipt.parent,
                &context
            )
            .is_err()
        );
    }

    #[test]
    fn authority_encoded_ceiling_tracks_the_existing_complete_source_lease_quote() {
        use crate::source_generation::{MAX_SOURCE_AUTHORITY_BYTES, source_authority_memory_bytes};
        assert_eq!(MAX_BYTES, MAX_SOURCE_AUTHORITY_BYTES);
        assert_eq!(MAX_BYTES, 1_069_547_520);
        assert!(
            source_authority_memory_bytes(MAX_BYTES).unwrap()
                > source_authority_memory_bytes(MAX_SOURCE_FILE_CATALOG_BYTES).unwrap()
        );
        assert_eq!(
            source_authority_memory_bytes(MAX_BYTES).unwrap(),
            MAX_FIRST_SLICE_GENERATION_MEMORY_BYTES
        );
        assert!(
            source_authority_memory_bytes(MAX_BYTES + 1).unwrap()
                > MAX_FIRST_SLICE_GENERATION_MEMORY_BYTES
        );
        assert!(matches!(
            source_authority_memory_bytes(u64::MAX),
            Err(FirstSliceError::Limits)
        ));
    }

    #[test]
    fn valid_v1_authority_uses_exact_bounded_writer_admission_and_preserves_wire_bytes() {
        let (_storage, _fixture, paths, receipt, _, _) =
            super::super::source_only_tests::source_only_reopen_fixture();
        let directory = paths
            .state_dir()
            .join("first-slice/repositories")
            .join(receipt.repository.to_string())
            .join(receipt.generation.to_string());
        let original = std::fs::read(directory.join(FILENAME)).unwrap();
        let cancellation = Cancellation::new();
        let context = GenerationContext::new(&cancellation, GenerationBudget::default());
        let verified = rootlight_catalog::OracleReader::open_in(&directory, &context)
            .unwrap()
            .read_verified(&context)
            .unwrap();
        let exact = u64::try_from(original.len()).unwrap();
        let mut accepted = AuthorityWriter::new(Vec::new(), exact);
        export_for_write(&verified, &mut accepted, &context).unwrap();
        assert_eq!(accepted.bytes, exact);
        assert_eq!(accepted.inner, original);
        assert_eq!(
            ContentHash::from_bytes(*accepted.digest.finalize().as_bytes()),
            content_hash_bytes(&original)
        );

        let mut refused = AuthorityWriter::new(Vec::new(), exact - 1);
        assert!(
            matches!(export_for_write(&verified, &mut refused, &context),
            Err(FirstSliceError::ResourceLimit { resource: crate::FirstSliceResource::MemoryBytes, observed, limit })
                if observed > limit && limit == crate::source_generation::source_authority_memory_bytes(exact - 1).unwrap())
        );
        assert!(refused.bytes < exact);
        assert!(original.starts_with(&refused.inner));
        assert_eq!(std::fs::read(directory.join(FILENAME)).unwrap(), original);
        assert!(
            restore_authority(
                &original,
                receipt.repository,
                receipt.generation,
                receipt.parent,
                &context
            )
            .is_ok()
        );

        let cancelled = Cancellation::with_deadline(std::time::Instant::now());
        let cancelled_context = GenerationContext::new(&cancelled, GenerationBudget::default());
        let mut untouched = AuthorityWriter::new(Vec::new(), 0);
        assert!(matches!(
            export_for_write(&verified, &mut untouched, &cancelled_context),
            Err(FirstSliceError::Cancelled(_))
        ));
        assert!(untouched.inner.is_empty());
    }

    #[test]
    fn authority_writer_preserves_io_and_arithmetic_failures_as_strict_errors() {
        struct FailedOutput;
        impl Write for FailedOutput {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("injected output refusal"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let cancellation = Cancellation::new();
        let mut io = AuthorityWriter::new(FailedOutput, MAX_BYTES);
        assert!(io.write_all(b"x").is_err());
        assert!(matches!(
            io.serialization_error(SourceAuthorityError::Encoding, &cancellation),
            FirstSliceError::Catalog
        ));
        assert_eq!(io.bytes, 0);
        let mut overflow = AuthorityWriter::new(Vec::new(), MAX_BYTES);
        overflow.bytes = u64::MAX;
        assert!(overflow.write_all(b"x").is_err());
        assert!(matches!(
            overflow.serialization_error(SourceAuthorityError::Encoding, &cancellation),
            FirstSliceError::Limits
        ));
        assert!(overflow.inner.is_empty());

        let mut first = AuthorityWriter::new(Vec::new(), 0);
        assert!(first.write_all(b"x").is_err());
        first.bytes = u64::MAX;
        assert!(first.write_all(b"x").is_err());
        assert!(matches!(
            first.serialization_error(SourceAuthorityError::Encoding, &cancellation),
            FirstSliceError::ResourceLimit {
                resource: crate::FirstSliceResource::MemoryBytes,
                ..
            }
        ));
        assert!(first.inner.is_empty());
        let mut cancelled = AuthorityWriter::new(Vec::new(), 0);
        assert!(cancelled.write_all(b"x").is_err());
        let deadline = Cancellation::with_deadline(std::time::Instant::now());
        assert!(matches!(
            cancelled.serialization_error(SourceAuthorityError::Encoding, &deadline),
            FirstSliceError::Cancelled(_)
        ));
        assert!(cancelled.inner.is_empty());
    }
}
