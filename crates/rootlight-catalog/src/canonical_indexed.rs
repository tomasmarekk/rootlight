//! Retained-header reads expose bounded indexed methods, without snapshot access.
//! The service owns directory retention while each selected decoder checks its payload.

use std::path::Path;

use rootlight_ids::{FactId, FileId, SymbolId};
use rootlight_ir::{
    CoverageRecord, EntityRecord, ExtensionEnvelope, FileRecord, OccurrenceRecord,
    ProvenanceRecord, RelationRecord,
};
use rootlight_storage::{
    CoverageReadRequest, GenerationContext, GenerationMetadata, GenerationReadLimit,
    GenerationReader, GenerationStats, IdentityVerifiedGeneration, OccurrenceReadRequest, ReadPage,
    RelationReadRequest,
};

use crate::{CatalogError, CatalogErrorKind, OracleReader};

/// Indexed access to one canonical generation authenticated against a retained pin.
///
/// The caller owns immutable directory retention for this reader's entire life.
/// Opening checks the account-private database, schema, sealed scalar header,
/// retained metadata, known file/entity census and allocated bytes. It does not
/// scan unrelated payloads, authenticate whole-database integrity, or hydrate a
/// snapshot. Each indexed decoder independently enforces its row and byte bounds.
/// Declared logical RDF headers require a different capability; their member
/// payloads are not opened or validated here.
///
/// This type has no inner-reader conversion, export, or snapshot method.
/// [`GenerationReader::read_generation`] refuses before reading payloads.
#[derive(Debug)]
pub struct CanonicalIndexedReader {
    reader: OracleReader,
}

impl CanonicalIndexedReader {
    /// Opens bounded indexed access beneath a caller-retained private directory.
    ///
    /// `expected` and the census/byte values must come from the same retained
    /// immutable generation. They convey expected authority, not a retention lease.
    ///
    /// # Errors
    /// Returns typed catalog failures for private-file, schema, header, pin,
    /// cancellation or budget errors. A declared logical layout returns
    /// [`CatalogErrorKind::PartitionedMaterializationRequired`] before member reads.
    pub fn open_in(
        directory: &Path,
        expected: GenerationMetadata,
        expected_files: u64,
        expected_entities: u64,
        expected_allocated_bytes: u64,
        context: &GenerationContext<'_>,
    ) -> Result<Self, CatalogError> {
        Ok(Self {
            reader: OracleReader::open_canonical_in(
                directory,
                expected,
                expected_files,
                expected_entities,
                expected_allocated_bytes,
                context,
            )?,
        })
    }
}

impl GenerationReader for CanonicalIndexedReader {
    type Error = CatalogError;

    fn metadata(&self) -> GenerationMetadata {
        self.reader.metadata()
    }
    fn stats(&self) -> GenerationStats {
        self.reader.stats()
    }
    fn file(
        &self,
        id: FileId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<FileRecord>, Self::Error> {
        self.reader.file(id, context)
    }
    fn entity(
        &self,
        id: SymbolId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<EntityRecord>, Self::Error> {
        self.reader.entity(id, context)
    }
    fn relations(
        &self,
        request: &RelationReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<RelationRecord>, Self::Error> {
        self.reader.relations(request, context)
    }
    fn occurrences(
        &self,
        request: &OccurrenceReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<OccurrenceRecord>, Self::Error> {
        self.reader.occurrences(request, context)
    }
    fn provenance(
        &self,
        id: FactId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ProvenanceRecord>, Self::Error> {
        self.reader.provenance(id, context)
    }
    fn coverage(
        &self,
        request: &CoverageReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<CoverageRecord>, Self::Error> {
        self.reader.coverage(request, context)
    }
    fn extensions(
        &self,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, Self::Error> {
        self.reader.extensions(after, limit, context)
    }
    fn extensions_for_file(
        &self,
        file: FileId,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ReadPage<ExtensionEnvelope>>, Self::Error> {
        self.reader.extensions_for_file(file, after, limit, context)
    }
    fn read_generation(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, Self::Error> {
        context.check().map_err(CatalogError::control)?;
        Err(CatalogError::new(CatalogErrorKind::IdentityProofRequired))
    }
}
