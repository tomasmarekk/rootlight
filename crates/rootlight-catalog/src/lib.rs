//! Defensive SQLite ownership for Rootlight control and oracle databases.
//!
//! The caller owns private-directory creation, generation publication, fsync,
//! leases, and retention. This crate owns each private SQLite file and its
//! normalized schema, defensive configuration, and integrity verification.

#![deny(unsafe_code)]

mod canonical_indexed;
mod codec;
pub use canonical_indexed::CanonicalIndexedReader;
mod indexed_read;
mod layout_census;
mod rdf_digest;
mod rdf_partition;
pub use rdf_digest::OracleRdfDigestSource;
mod read;
mod schema;
mod write;
pub use layout_census::{OracleLayoutCensus, OracleLayoutFragment, OracleLayoutPreview};
pub use rdf_partition::{
    RdfPartitionCensus, RdfPartitionReader, RdfPartitionStage, RdfPartitionWriter,
};

#[cfg(test)]
extern crate self as rootlight_catalog;
#[cfg(test)]
mod oracle_roundtrip_tests;

use std::{
    collections::BTreeMap,
    error::Error,
    fmt, io,
    path::{Path, PathBuf},
    sync::Mutex,
};

use rootlight_ids::{ContentHash, FactId, FileId, SymbolId};
use rootlight_ir::{
    CoverageRecord, EntityRecord, ExtensionEnvelope, FileRecord, OccurrenceRecord,
    ProvenanceRecord, RelationRecord,
};
use rootlight_storage::{
    CoverageReadRequest, GENERATION_CONTRACT_VERSION, GenerationContext, GenerationControlError,
    GenerationMetadata, GenerationReadLimit, GenerationReader, GenerationResource,
    GenerationSnapshot, GenerationStats, GenerationValidationError, GenerationWriter,
    IdentityVerificationError, IdentityVerifiedGeneration, IdentityVerifiedRdfBase,
    OccurrenceReadRequest, ReadPage, RelationReadRequest,
};
use rusqlite::Connection;

/// Private control-plane database filename beneath the caller-owned state root.
pub const CATALOG_FILENAME: &str = "catalog.sqlite3";
/// Sealed oracle filename beneath a caller-owned generation directory.
pub const ORACLE_FILENAME: &str = "oracle.sqlite3";
/// Minimum bundled SQLite version containing the required WAL corruption fix.
pub const MIN_SQLITE_VERSION_NUMBER: i32 = 3_051_003;
/// Bounded wait in milliseconds for transient SQLite contention.
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 250;

fn sqlite_database_path(directory: &Path, filename: &str) -> Result<PathBuf, CatalogError> {
    #[cfg(windows)]
    {
        // SQLite derives rollback-journal and WAL sidecar names after opening
        // the database, so it must receive a verbatim path before that boundary.
        let directory = std::fs::canonicalize(directory)
            .map_err(|error| CatalogError::io(CatalogErrorKind::Storage, error))?;
        Ok(directory.join(filename))
    }
    #[cfg(not(windows))]
    {
        Ok(directory.join(filename))
    }
}

/// SQLite schema identity pinned by generated compatibility fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaCompatibility {
    application_id: u32,
    schema_version: u32,
    checksum: ContentHash,
}

impl SchemaCompatibility {
    pub(crate) const fn new(
        application_id: u32,
        schema_version: u32,
        checksum: ContentHash,
    ) -> Self {
        Self {
            application_id,
            schema_version,
            checksum,
        }
    }

    /// Returns the SQLite application identifier.
    #[must_use]
    pub const fn application_id(self) -> u32 {
        self.application_id
    }

    /// Returns the monotonic schema version stored in `user_version`.
    #[must_use]
    pub const fn schema_version(self) -> u32 {
        self.schema_version
    }

    /// Returns the checksum of the canonical fixed DDL ledger.
    #[must_use]
    pub const fn checksum(self) -> ContentHash {
        self.checksum
    }
}

/// Returns the current private control-catalog schema identity.
#[must_use]
pub fn catalog_schema_compatibility() -> SchemaCompatibility {
    schema::control_compatibility()
}

/// Returns the current sealed-oracle schema identity.
#[must_use]
pub fn oracle_schema_compatibility() -> SchemaCompatibility {
    schema::oracle_compatibility()
}

/// Owner of one private control-plane `catalog.sqlite3`.
pub struct Catalog {
    connection: Connection,
}

impl Catalog {
    /// Opens or initializes the control catalog beneath an existing state root.
    ///
    /// This method creates only `catalog.sqlite3`; it never creates, installs,
    /// renames, syncs, or removes the caller-owned directory.
    ///
    /// # Errors
    ///
    /// Linux, macOS, and Windows require an account-private caller-owned state
    /// root and enforce a no-link, owner-only database file. Other targets fail
    /// closed until their native access-control boundary is implemented.
    pub fn open_in(state_root: &Path) -> Result<Self, CatalogError> {
        let path = sqlite_database_path(state_root, CATALOG_FILENAME)?;
        let connection = schema::open_control(&path)?;
        Ok(Self { connection })
    }

    /// Revalidates the fixed control schema and SQLite integrity.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] when the database no longer matches its schema
    /// ledger, defensive settings, or integrity invariants.
    pub fn verify(&self) -> Result<(), CatalogError> {
        schema::validate_control(&self.connection)
    }
}

impl fmt::Debug for Catalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Catalog").finish_non_exhaustive()
    }
}

/// Single-use writer for one caller-owned `oracle.sqlite3`.
pub struct OracleWriter {
    connection: Connection,
    path: PathBuf,
}

impl OracleWriter {
    /// Creates a new oracle inside an existing generation directory.
    ///
    /// The target must not exist. Cleanup of a failed operation remains with
    /// the caller that owns the generation staging directory.
    ///
    /// # Errors
    ///
    /// Linux, macOS, and Windows require an account-private caller-owned
    /// generation directory and enforce a no-link, owner-only database file.
    /// Other targets fail closed until their native access-control boundary is
    /// implemented.
    pub fn create_in(generation_directory: &Path) -> Result<Self, CatalogError> {
        let path = sqlite_database_path(generation_directory, ORACLE_FILENAME)?;
        let connection = schema::create_oracle(&path)?;
        Ok(Self { connection, path })
    }

    /// Stores a verified incomplete RDF base without granting query authority.
    ///
    /// All committed members must be present and authenticated by a logical
    /// reader before this storage set can be published as a complete generation.
    ///
    /// # Errors
    /// Rejects unchanged base quotas, unknown critical extensions, corruption,
    /// storage failure, or interruption.
    pub fn write_rdf_base(
        mut self,
        base: IdentityVerifiedRdfBase,
        context: &GenerationContext<'_>,
    ) -> Result<(), CatalogError> {
        let (metadata, document, sources) = base.into_base_parts();
        let snapshot = GenerationSnapshot::new_with_source_files_and_context(
            metadata,
            document,
            sources,
            &rootlight_ir::IrLimits::default(),
            &rootlight_storage::rdf_partition_extension_support(),
            context,
        )
        .map_err(|error| match error {
            rootlight_storage::GenerationSnapshotError::Control(error) => {
                CatalogError::control(error)
            }
            rootlight_storage::GenerationSnapshotError::Validation(error) => {
                CatalogError::corrupt_generation(error)
            }
        })?;
        schema::install_generation_cancellation(&self.connection, context)?;
        write::write_rdf_base(&mut self.connection, &snapshot, context)?;
        schema::validate_logical_oracle(&self.connection, context)
    }

    /// Writes a complete generation and consumes the mutable writer.
    ///
    /// The returned reader reopens the database read-only after the bounded
    /// transaction commits. This method performs no publication or filesystem
    /// durability orchestration.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] for cancellation, budget, invalid generation,
    /// corruption, contention, or storage failures.
    pub fn seal(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<OracleReader, CatalogError> {
        self.seal_and_retain(generation, context)
            .map(|(reader, _generation)| reader)
    }

    /// Writes one generation and returns its identity-verified readback.
    ///
    /// The input capability is released before readback materialization so a
    /// substantial generation is not retained twice in process memory.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::seal`].
    pub fn seal_and_retain(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<(OracleReader, IdentityVerifiedGeneration), CatalogError> {
        let reader = self.seal_snapshot(generation.snapshot(), context)?;
        drop(generation);
        let readback = reader.read_verified(context)?;
        Ok((reader, readback))
    }

    /// Writes one generation while retaining the verified input capability.
    ///
    /// The reopened reader still validates the sealed schema and exact
    /// generation statistics. This variant avoids a full materializing
    /// readback when the already verified in-memory generation remains the
    /// publication authority. A later durable reopen still performs the full
    /// canonical document-hash verification.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::seal`].
    pub fn seal_preserving_verified(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<(OracleReader, IdentityVerifiedGeneration), CatalogError> {
        let reader = self.seal_snapshot(generation.snapshot(), context)?;
        Ok((reader, generation))
    }

    /// Seals while returning the exact logical read plan measured by this write.
    ///
    /// Payload maxima reuse the existing serialization pass; no extra database
    /// census or materializing readback is performed. A future reopen still
    /// validates its own same-transaction plan and all persisted identities.
    ///
    /// # Errors
    /// Returns the same failures as [`Self::seal_preserving_verified`].
    pub fn seal_preserving_verified_with_read_plan(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<
        (
            OracleReader,
            IdentityVerifiedGeneration,
            OracleReadMemoryPlan,
        ),
        CatalogError,
    > {
        let (reader, plan) = self.seal_snapshot_with_read_plan(generation.snapshot(), context)?;
        Ok((reader, generation, plan))
    }

    #[cfg(test)]
    pub(crate) fn seal_unverified_for_test(
        self,
        generation: GenerationSnapshot,
        context: &GenerationContext<'_>,
    ) -> Result<OracleReader, CatalogError> {
        let reader = self.seal_snapshot(&generation, context)?;
        if reader.read(context)?.ne(&generation) {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        Ok(reader)
    }

    fn seal_snapshot(
        self,
        generation: &GenerationSnapshot,
        context: &GenerationContext<'_>,
    ) -> Result<OracleReader, CatalogError> {
        self.seal_snapshot_with_read_plan(generation, context)
            .map(|(reader, _)| reader)
    }

    fn seal_snapshot_with_read_plan(
        self,
        generation: &GenerationSnapshot,
        context: &GenerationContext<'_>,
    ) -> Result<(OracleReader, OracleReadMemoryPlan), CatalogError> {
        let Self {
            mut connection,
            path,
        } = self;
        schema::install_generation_cancellation(&connection, context)?;
        let written = write::write_generation_with_metadata(&mut connection, generation, context)?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(CatalogError::sqlite)?;
        let cardinality = read::validate_payload_cardinality(
            &transaction,
            generation.metadata().contract_version(),
            written.stats,
            context,
        )?;
        let symbol_envelopes = read::symbol_envelope_census(
            &transaction,
            generation.metadata(),
            written.stats.extensions(),
            context,
        )?;
        let skipped_metadata_bytes =
            read::skipped_metadata_bytes(&transaction, written.stats, context)?;
        let plan = read::oracle_read_memory_plan(
            generation.metadata().contract_version(),
            written.stats,
            written.maximum_payload_bytes,
            cardinality,
            symbol_envelopes.rows,
        )?
        .with_nonretained_metadata_bytes(
            skipped_metadata_bytes
                .checked_add(symbol_envelopes.metadata_bytes)
                .ok_or_else(|| CatalogError::new(CatalogErrorKind::Storage))?,
        )?;
        transaction.commit().map_err(CatalogError::sqlite)?;
        drop(connection);
        let reader = OracleReader::open_path(path, context)?;
        if reader.stats != written.stats {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        Ok((reader, plan))
    }
}

impl fmt::Debug for OracleWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OracleWriter")
            .finish_non_exhaustive()
    }
}

impl GenerationWriter for OracleWriter {
    type Error = CatalogError;

    fn write_generation(
        self: Box<Self>,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<GenerationStats, Self::Error> {
        self.seal(generation, context).map(|reader| reader.stats)
    }
}

/// Read-only handle that reopens one sealed generation per bounded read.
pub struct OracleReader {
    path: PathBuf,
    metadata: GenerationMetadata,
    stats: GenerationStats,
    base_stats: GenerationStats,
    rdf_partitions: Vec<RdfPartitionReader>,
    base_connection: Option<Mutex<Connection>>,
}

/// Conservative materialization workspace for one validated oracle read.
///
/// The plan is derived and admitted within the same read transaction. It keeps
/// typed vector and validation workspaces for closed records, full envelopes for
/// remaining opaque and auxiliary rows, and transient decoding of one opaque or locator payload.
/// It is a logical reservation, not an allocator, heap, or RSS measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleReadMemoryPlan {
    stats: GenerationStats,
    retained_text_bytes: u64,
    physical_rows: u64,
    identity_registry_rows: u64,
    record_workspace_bytes: u64,
    maximum_payload_bytes: u64,
    transient_decode_bytes: u64,
    materialization_bytes: u64,
}

impl OracleReadMemoryPlan {
    /// Returns the validated persisted logical and physical statistics.
    #[must_use]
    pub const fn stats(self) -> GenerationStats {
        self.stats
    }

    /// Returns retained encoded text and closed-child allowance, excluding JSON metadata.
    ///
    /// Persisted statistics continue to count complete encoded payloads. Escaping
    /// overhead remains for retained strings. Only recognized closed transport
    /// metadata is excluded; dynamic extension and nonempty skipped-derivation
    /// payloads retain their complete encoded allowance. Recognized symbol envelopes
    /// also retain the fixed derivation-buffer reserve for single-copy consumers.
    #[must_use]
    pub const fn retained_text_bytes(self) -> u64 {
        self.retained_text_bytes
    }

    pub(crate) fn with_nonretained_metadata_bytes(
        mut self,
        metadata_bytes: u64,
    ) -> Result<Self, CatalogError> {
        self.retained_text_bytes = self
            .stats
            .text_bytes()
            .checked_sub(metadata_bytes)
            .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))?;
        Ok(self)
    }

    /// Returns the actual physical census, including the legacy seal adjustment.
    #[must_use]
    pub const fn physical_rows(self) -> u64 {
        self.physical_rows
    }

    /// Returns the exact count of closed identity-registry entries.
    #[must_use]
    pub const fn identity_registry_rows(self) -> u64 {
        self.identity_registry_rows
    }

    /// Returns fixed record and registry workspace, excluding dynamic text.
    #[must_use]
    pub const fn record_workspace_bytes(self) -> u64 {
        self.record_workspace_bytes
    }

    /// Returns the largest encoded opaque or locator payload in this transaction.
    #[must_use]
    pub const fn maximum_payload_bytes(self) -> u64 {
        self.maximum_payload_bytes
    }

    /// Returns the additional workspace for transient single-payload decoding.
    #[must_use]
    pub const fn transient_decode_bytes(self) -> u64 {
        self.transient_decode_bytes
    }

    /// Returns checked record workspace plus transient decoding workspace.
    ///
    /// Callers must separately reserve retained text, derived indexes, source
    /// sidecars, and any other state they keep alive during materialization.
    #[must_use]
    pub const fn materialization_bytes(self) -> u64 {
        self.materialization_bytes
    }
}

/// Separates catalog failures from a caller's typed admission rejection.
pub enum OracleReadAdmissionError<E> {
    /// Validation, decoding, cancellation, or storage failed in the catalog.
    Catalog(CatalogError),
    /// The caller rejected materialization before record maps were allocated.
    Admission(E),
}

impl<E> From<CatalogError> for OracleReadAdmissionError<E> {
    fn from(error: CatalogError) -> Self {
        Self::Catalog(error)
    }
}

impl<E> fmt::Debug for OracleReadAdmissionError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Catalog(error) => formatter
                .debug_tuple("OracleReadAdmissionError::Catalog")
                .field(error)
                .finish(),
            Self::Admission(_) => formatter.write_str("OracleReadAdmissionError::Admission(..)"),
        }
    }
}

impl<E> fmt::Display for OracleReadAdmissionError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Catalog(error) => fmt::Display::fmt(error, formatter),
            Self::Admission(_) => formatter.write_str("oracle materialization admission failed"),
        }
    }
}

impl<E: Error + 'static> Error for OracleReadAdmissionError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Catalog(error) => Some(error),
            Self::Admission(error) => Some(error),
        }
    }
}

impl OracleReader {
    /// Opens and verifies the oracle inside a generation directory.
    ///
    /// # Errors
    ///
    /// Linux, macOS, and Windows require an account-private caller-owned
    /// generation directory and enforce a no-link, owner-only database file.
    /// Other targets fail closed until their native access-control boundary is
    /// implemented.
    pub fn open_in(
        generation_directory: &Path,
        context: &GenerationContext<'_>,
    ) -> Result<Self, CatalogError> {
        Self::open_path(
            sqlite_database_path(generation_directory, ORACLE_FILENAME)?,
            context,
        )
    }

    /// Opens a canonical indexed reader without materializing a generation.
    ///
    /// The caller must keep its immutable generation directory retained until
    /// this reader is dropped. This method authenticates the private database,
    /// sealed header against `expected`, and schema, and retains its read-only
    /// connection. It does not census or quick-check unrelated payloads. A declared
    /// logical RDF base is refused before decoding its base or opening members;
    /// that refusal does not claim validation of the separate RDF payloads.
    ///
    /// # Errors
    /// Returns [`CatalogError`] for private-file, schema, header, cancellation or
    /// budget failures. [`CatalogErrorKind::PartitionedMaterializationRequired`]
    /// identifies a supported declared logical layout requiring another reader.
    fn open_canonical_in(
        generation_directory: &Path,
        expected: GenerationMetadata,
        expected_files: u64,
        expected_entities: u64,
        expected_allocated_bytes: u64,
        context: &GenerationContext<'_>,
    ) -> Result<Self, CatalogError> {
        let path = sqlite_database_path(generation_directory, ORACLE_FILENAME)?;
        let connection = schema::open_logical_oracle_reader(&path, context)?;
        let (metadata, stats, _) = read::read_indexed_header(&connection, context)?;
        if metadata != expected
            || stats.files() != expected_files
            || stats.entities() != expected_entities
            || expected_allocated_bytes == 0
        {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        let allocated = schema::oracle_allocated_bytes(&connection)?;
        let rdf_base = schema::is_rdf_base(&connection)?;
        if allocated > expected_allocated_bytes
            || (!rdf_base && allocated != expected_allocated_bytes)
        {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        if rdf_base {
            return Err(CatalogError::new(
                CatalogErrorKind::PartitionedMaterializationRequired,
            ));
        }
        context.check().map_err(CatalogError::control)?;
        Ok(Self {
            path,
            metadata,
            stats,
            base_stats: stats,
            rdf_partitions: Vec::new(),
            base_connection: Some(Mutex::new(connection)),
        })
    }

    /// Returns SQLite bytes allocated by the sealed on-disk database.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] for cancellation, an invalid private-file
    /// boundary, or unavailable or inconsistent page accounting.
    pub fn allocated_bytes(&self, context: &GenerationContext<'_>) -> Result<u64, CatalogError> {
        context.check().map_err(CatalogError::control)?;
        let mut bytes = if let Some(connection) = &self.base_connection {
            let connection = connection
                .lock()
                .map_err(|_| CatalogError::new(CatalogErrorKind::Corrupt))?;
            schema::oracle_allocated_bytes(&connection)?
        } else {
            let connection = schema::open_oracle_reader(&self.path, context)?;
            schema::oracle_allocated_bytes(&connection)?
        };
        for partition in &self.rdf_partitions {
            context.check().map_err(CatalogError::control)?;
            bytes = bytes
                .checked_add(partition.allocated_bytes(context)?)
                .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))?;
        }
        context.check().map_err(CatalogError::control)?;
        Ok(bytes)
    }

    fn open_path(path: PathBuf, context: &GenerationContext<'_>) -> Result<Self, CatalogError> {
        context.check().map_err(CatalogError::control)?;
        let connection = schema::open_logical_oracle_reader(&path, context)?;
        let (metadata, stats, _) = read::read_header(&connection, context)?;
        schema::validate_logical_oracle(&connection, context)?;
        let rdf_base = schema::is_rdf_base(&connection)?;
        if rdf_base != read::has_rdf_partition_set(&connection, context)? {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        if rdf_base {
            let base = read::read_rdf_base(&connection, metadata, stats, context)?;
            let directory = path
                .parent()
                .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))?;
            let mut logical_stats = stats;
            let rdf_count = base.partitions().iter().try_fold(0_u64, |total, part| {
                total
                    .checked_add(part.record_count())
                    .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))
            })?;
            context
                .require(GenerationResource::Rows, rdf_count)
                .map_err(CatalogError::control)?;
            let mut common = base.base_document().clone();
            common.extensions.retain(|record| {
                record.namespace != rootlight_storage::RDF_PARTITION_SET_NAMESPACE
            });
            let neutral_ids = rootlight_ir::GenerationNeutralFactIdIndex::new(
                &common,
                &rootlight_ir::IrLimits::default(),
                &rootlight_ir::ExtensionSupport::default(),
                || context.check().is_ok(),
            )
            .map_err(|_| {
                context.check().map_or_else(CatalogError::control, |()| {
                    CatalogError::new(CatalogErrorKind::Corrupt)
                })
            })?;
            drop(common);
            let mut partitions = Vec::new();
            partitions
                .try_reserve_exact(base.partitions().len())
                .map_err(|_| CatalogError::new(CatalogErrorKind::Storage))?;
            for descriptor in base.partitions() {
                let partition = RdfPartitionReader::open_for_base(
                    directory,
                    descriptor,
                    &base,
                    &connection,
                    &neutral_ids,
                    context,
                )?;
                logical_stats = partition
                    .census()
                    .checked_add_to(logical_stats, partition.new_base_sources())
                    .map_err(CatalogError::corrupt_generation)?;
                partitions.push(partition);
            }
            drop(base);
            return Ok(Self {
                path,
                metadata,
                stats: logical_stats,
                base_stats: stats,
                rdf_partitions: partitions,
                base_connection: Some(Mutex::new(connection)),
            });
        }
        drop(connection);
        Ok(Self {
            path,
            metadata,
            stats,
            base_stats: stats,
            rdf_partitions: Vec::new(),
            base_connection: None,
        })
    }

    /// Materializes the owned canonical generation.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] for cancellation, budget exhaustion,
    /// compatibility, corruption, or storage failures.
    pub fn read(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<GenerationSnapshot, CatalogError> {
        self.require_materializable(context)?;
        let connection = schema::open_oracle_reader(&self.path, context)?;
        let snapshot = read::read_generation(&connection, self.metadata, self.stats, context)?;
        schema::validate_oracle(&connection, context)?;
        Ok(snapshot)
    }

    /// Admits materialization within the transaction that validates its plan.
    ///
    /// The callback runs once after bounded header, text, physical-census, and
    /// payload-length validation, before source or record maps are built. Its
    /// rejection is preserved separately from catalog corruption. Successful
    /// admission does not bypass any existing decode or canonical checks.
    ///
    /// # Errors
    ///
    /// Returns [`OracleReadAdmissionError::Catalog`] for the same failures as
    /// [`Self::read`], or [`OracleReadAdmissionError::Admission`] for the exact
    /// caller rejection. Cancellation is checked after the callback as well.
    pub fn read_with_admission<E>(
        &self,
        context: &GenerationContext<'_>,
        admit: impl FnOnce(OracleReadMemoryPlan) -> Result<(), E>,
    ) -> Result<GenerationSnapshot, OracleReadAdmissionError<E>> {
        self.require_materializable(context)?;
        let connection = schema::open_oracle_reader(&self.path, context)?;
        let snapshot = read::read_generation_with_admission(
            &connection,
            self.metadata,
            self.stats,
            context,
            admit,
        )?;
        schema::validate_oracle(&connection, context)?;
        Ok(snapshot)
    }

    /// Materializes only generations carrying a validated identity proof.
    ///
    /// Legacy generation contracts in a supported schema remain readable through
    /// [`Self::read`], but cannot enter the backend-neutral query contract without
    /// the current identity proof. Supported sealed schemas remain readable.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogErrorKind::IdentityProofRequired`] for readable legacy
    /// generations that predate the current identity-claim recipe.
    pub fn read_verified(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, CatalogError> {
        let snapshot = self.read(context)?;
        IdentityVerifiedGeneration::verify_snapshot(snapshot, context)
            .map_err(identity_catalog_error)
    }

    fn with_indexed_connection<T>(
        &self,
        context: &GenerationContext<'_>,
        read: impl FnOnce(&Connection) -> Result<T, CatalogError>,
    ) -> Result<T, CatalogError> {
        require_indexed_contract(self.metadata)?;
        context.check().map_err(CatalogError::control)?;
        if let Some(connection) = &self.base_connection {
            let connection = connection
                .lock()
                .map_err(|_| CatalogError::new(CatalogErrorKind::Corrupt))?;
            schema::install_generation_cancellation(&connection, context)?;
            let result = read(&connection)?;
            context.check().map_err(CatalogError::control)?;
            return Ok(result);
        }
        let connection = schema::open_oracle_reader(&self.path, context)?;
        let result = read(&connection)?;
        context.check().map_err(CatalogError::control)?;
        Ok(result)
    }

    /// Admits and reads only the verified incomplete base of this complete RDF set.
    ///
    /// The returned capability cannot enter canonical generation APIs. Callers
    /// retain this complete logical reader when projecting or reading its leaves.
    /// The callback also receives its retained neutral-ID capacity charge, which
    /// remains owned until the reader and its final lease are dropped.
    ///
    /// # Errors
    /// Rejects a canonical-only reader, base/set identity drift, caller admission,
    /// corruption and cancellation without reconstructing RDF leaf payloads.
    pub fn read_rdf_base_with_admission<E>(
        &self,
        context: &GenerationContext<'_>,
        admit: impl FnOnce(OracleReadMemoryPlan, u64) -> Result<(), E>,
    ) -> Result<IdentityVerifiedRdfBase, OracleReadAdmissionError<E>> {
        context.check().map_err(CatalogError::control)?;
        let connection = self
            .base_connection
            .as_ref()
            .ok_or_else(|| CatalogError::new(CatalogErrorKind::PartitionedMaterializationRequired))?
            .lock()
            .map_err(|_| CatalogError::new(CatalogErrorKind::Corrupt))?;
        schema::install_generation_cancellation(&connection, context)?;
        let retained_hint_bytes = self.rdf_partitions.iter().try_fold(0_u64, |total, part| {
            total
                .checked_add(part.neutral_id_bytes()?)
                .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))
        })?;
        let base = read::read_rdf_base_with_admission(
            &connection,
            self.metadata,
            self.base_stats,
            context,
            |plan| admit(plan, retained_hint_bytes),
        )?;
        if base.partitions().len() != self.rdf_partitions.len()
            || base
                .partitions()
                .iter()
                .zip(&self.rdf_partitions)
                .any(|(expected, part)| expected != part.descriptor())
        {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt).into());
        }
        context.check().map_err(CatalogError::control)?;
        Ok(base)
    }

    fn require_materializable(&self, context: &GenerationContext<'_>) -> Result<(), CatalogError> {
        context.check().map_err(CatalogError::control)?;
        if !self.rdf_partitions.is_empty() {
            return Err(CatalogError::new(
                CatalogErrorKind::PartitionedMaterializationRequired,
            ));
        }
        Ok(())
    }

    fn set_extensions(
        &self,
        file: Option<FileId>,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, CatalogError> {
        self.with_indexed_connection(context, |connection| {
            let mut state = indexed_read::IndexedReadState::new(context)?;
            let selected_file = file
                .map(|file| {
                    indexed_read::read_file(connection, self.metadata, file, context, &mut state)
                })
                .transpose()?
                .flatten();
            let mut total = indexed_read::extension_count(
                connection,
                file,
                self.base_stats.extensions(),
                &mut state,
                context,
            )?;
            let mut heads = BTreeMap::new();
            if let Some(id) =
                indexed_read::extension_ids(connection, file, after, 1, &mut state, context)?
                    .first()
            {
                heads.insert(*id, 0usize);
            }
            for (index, partition) in self.rdf_partitions.iter().enumerate() {
                if file.is_some_and(|file| file != partition.descriptor().file()) {
                    continue;
                }
                total = total
                    .checked_add(partition.descriptor().record_count())
                    .ok_or_else(|| CatalogError::new(CatalogErrorKind::Corrupt))?;
                if let Some(id) = partition.select_ids(after, 1, context)?.first() {
                    state.observe_row(context)?;
                    if heads.insert(*id, index + 1).is_some() {
                        return Err(CatalogError::new(CatalogErrorKind::Corrupt));
                    }
                }
            }
            if (file.is_none() && total != self.stats.extensions())
                || (file.is_some() && selected_file.is_none() && total != 0)
            {
                return Err(CatalogError::new(CatalogErrorKind::Corrupt));
            }
            // Merge only stable IDs. No member may decode its own probe page
            // before the single logical page and its one probe are selected.
            let maximum = usize::from(limit.get()) + 1;
            let mut selected = BTreeMap::<usize, Vec<FactId>>::new();
            let mut selected_count = 0usize;
            while let Some((id, owner)) = heads.pop_first() {
                context.check().map_err(CatalogError::control)?;
                selected.entry(owner).or_default().push(id);
                selected_count += 1;
                if selected_count == maximum {
                    break;
                }
                let next = if owner == 0 {
                    indexed_read::extension_ids(connection, file, Some(id), 1, &mut state, context)?
                } else {
                    let next = self.rdf_partitions[owner - 1].select_ids(Some(id), 1, context)?;
                    if !next.is_empty() {
                        state.observe_row(context)?;
                    }
                    next
                };
                if let Some(next) = next.first()
                    && heads.insert(*next, owner).is_some()
                {
                    return Err(CatalogError::new(CatalogErrorKind::Corrupt));
                }
            }
            let mut records = Vec::new();
            records
                .try_reserve_exact(selected_count)
                .map_err(|_| CatalogError::new(CatalogErrorKind::Storage))?;
            for (owner, ids) in selected {
                let decoded = if owner == 0 {
                    indexed_read::read_extension_records(
                        connection,
                        self.metadata,
                        ids,
                        &mut state,
                        context,
                        selected_file.as_ref(),
                    )?
                } else {
                    self.rdf_partitions[owner - 1]
                        .read_selected_for_set(&ids, &mut state, context)?
                };
                records.extend(decoded);
            }
            records.sort_by_key(|record| record.id);
            if records.windows(2).any(|pair| pair[0].id >= pair[1].id) {
                return Err(CatalogError::new(CatalogErrorKind::Corrupt));
            }
            ReadPage::from_limit_plus_one(records, total, limit, |record| record.id)
                .map_err(|_| CatalogError::new(CatalogErrorKind::Corrupt))
        })
    }
}

fn identity_catalog_error(error: IdentityVerificationError) -> CatalogError {
    match error {
        IdentityVerificationError::Control(error) => CatalogError::control(error),
        IdentityVerificationError::ResourceUnavailable => {
            CatalogError::identity_resource_unavailable()
        }
        IdentityVerificationError::LegacyContract | IdentityVerificationError::MissingClaim => {
            CatalogError::new(CatalogErrorKind::IdentityProofRequired)
        }
        IdentityVerificationError::InvalidGeneration
        | IdentityVerificationError::DuplicateClaim
        | IdentityVerificationError::IdentityMismatch(_)
        | IdentityVerificationError::ManifestMismatch
        | IdentityVerificationError::UnsupportedExtension
        | IdentityVerificationError::RecipeEncoding => CatalogError::new(CatalogErrorKind::Corrupt),
    }
}

impl fmt::Debug for OracleReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OracleReader")
            .field("metadata", &self.metadata)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl GenerationReader for OracleReader {
    type Error = CatalogError;

    fn metadata(&self) -> GenerationMetadata {
        self.metadata
    }

    fn stats(&self) -> GenerationStats {
        self.stats
    }

    fn file(
        &self,
        id: FileId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<FileRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::file(connection, self.metadata, id, context)
        })
    }

    fn entity(
        &self,
        id: SymbolId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<EntityRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::entity(connection, self.metadata, id, context)
        })
    }

    fn relations(
        &self,
        request: &RelationReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<RelationRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::relations(
                connection,
                self.metadata,
                self.stats.relations(),
                request,
                context,
            )
        })
    }

    fn occurrences(
        &self,
        request: &OccurrenceReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<OccurrenceRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::occurrences(
                connection,
                self.metadata,
                self.stats.occurrences(),
                request,
                context,
            )
        })
    }

    fn provenance(
        &self,
        id: FactId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ProvenanceRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::provenance(connection, self.metadata, id, context)
        })
    }

    fn coverage(
        &self,
        request: &CoverageReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<CoverageRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::coverage(
                connection,
                self.metadata,
                self.stats.coverage(),
                request,
                context,
            )
        })
    }

    fn extensions(
        &self,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, Self::Error> {
        if !self.rdf_partitions.is_empty() {
            return self.set_extensions(None, after, limit, context);
        }
        self.with_indexed_connection(context, |connection| {
            indexed_read::extensions(
                connection,
                self.metadata,
                self.base_stats.extensions(),
                after,
                limit,
                context,
            )
        })
    }

    fn extensions_for_file(
        &self,
        file: FileId,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ReadPage<ExtensionEnvelope>>, Self::Error> {
        if !self.rdf_partitions.is_empty() {
            return self
                .set_extensions(Some(file), after, limit, context)
                .map(Some);
        }
        context.check().map_err(CatalogError::control)?;
        let connection = schema::open_oracle_reader(&self.path, context)?;
        if !schema::supports_extension_file_reads(&connection)? {
            return Ok(None);
        }
        require_indexed_contract(self.metadata)?;
        let page = indexed_read::extensions_for_file(
            &connection,
            self.metadata,
            self.stats.extensions(),
            file,
            after,
            limit,
            context,
        )?;
        context.check().map_err(CatalogError::control)?;
        Ok(Some(page))
    }

    fn read_generation(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, Self::Error> {
        self.read_verified(context)
    }
}

/// Single-use writer for an in-memory SQLite oracle.
///
/// This backend exercises the same normalized schema and logical contracts as
/// [`OracleWriter`] without creating a filesystem object. It is suitable for
/// bounded first-slice demos and tests, but it provides no durability,
/// cross-process sharing, crash recovery, or atomic filesystem publication.
pub struct EphemeralOracleWriter {
    connection: Connection,
}

impl EphemeralOracleWriter {
    /// Creates an empty in-memory oracle.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] when the bundled SQLite implementation cannot
    /// enforce the required defensive configuration or schema.
    pub fn create() -> Result<Self, CatalogError> {
        schema::create_ephemeral_oracle().map(|connection| Self { connection })
    }

    /// Writes and verifies one identity-checked generation.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] for cancellation, budget exhaustion, invalid
    /// generation data, corruption, or storage failure.
    pub fn seal(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<EphemeralOracleReader, CatalogError> {
        self.seal_and_retain(generation, context)
            .map(|(reader, _generation)| reader)
    }

    /// Writes one in-memory generation and returns its verified readback.
    ///
    /// The input capability is released before readback materialization so a
    /// substantial generation is not retained twice in process memory.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::seal`].
    pub fn seal_and_retain(
        self,
        generation: IdentityVerifiedGeneration,
        context: &GenerationContext<'_>,
    ) -> Result<(EphemeralOracleReader, IdentityVerifiedGeneration), CatalogError> {
        let reader = self.seal_snapshot(generation.snapshot(), context)?;
        drop(generation);
        let readback = reader.read_verified(context)?;
        Ok((reader, readback))
    }

    #[cfg(test)]
    fn seal_unverified_for_test(
        self,
        generation: GenerationSnapshot,
        context: &GenerationContext<'_>,
    ) -> Result<EphemeralOracleReader, CatalogError> {
        let reader = self.seal_snapshot(&generation, context)?;
        if reader.read(context)?.ne(&generation) {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        Ok(reader)
    }

    fn seal_snapshot(
        self,
        snapshot: &GenerationSnapshot,
        context: &GenerationContext<'_>,
    ) -> Result<EphemeralOracleReader, CatalogError> {
        let Self { mut connection } = self;
        schema::install_generation_cancellation(&connection, context)?;
        let expected_stats = write::write_generation(&mut connection, snapshot, context)?;
        schema::configure_ephemeral_oracle_reader(&connection, context)?;
        let (metadata, stats, _) = read::read_header(&connection, context)?;
        let reader = EphemeralOracleReader {
            connection: Mutex::new(connection),
            metadata,
            stats,
        };
        if stats != expected_stats {
            return Err(CatalogError::new(CatalogErrorKind::Corrupt));
        }
        Ok(reader)
    }
}

impl fmt::Debug for EphemeralOracleWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EphemeralOracleWriter")
            .finish_non_exhaustive()
    }
}

/// Read-only owner of one sealed in-memory SQLite oracle.
pub struct EphemeralOracleReader {
    connection: Mutex<Connection>,
    metadata: GenerationMetadata,
    stats: GenerationStats,
}

impl EphemeralOracleReader {
    /// Returns SQLite pages allocated by the sealed in-memory database.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] when page accounting is unavailable or
    /// internally inconsistent.
    pub fn allocated_bytes(&self) -> Result<u64, CatalogError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| CatalogError::new(CatalogErrorKind::Storage))?;
        schema::oracle_allocated_bytes(&connection)
    }

    /// Materializes the canonical generation from the in-memory oracle.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] for cancellation, budget exhaustion,
    /// corruption, or storage failure.
    pub fn read(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<GenerationSnapshot, CatalogError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| CatalogError::new(CatalogErrorKind::Storage))?;
        schema::install_generation_cancellation(&connection, context)?;
        let snapshot = read::read_generation(&connection, self.metadata, self.stats, context)?;
        schema::validate_oracle(&connection, context)?;
        Ok(snapshot)
    }

    /// Materializes and revalidates the generation identity proof.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogErrorKind::IdentityProofRequired`] when the stored
    /// generation does not carry the current identity contract.
    pub fn read_verified(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, CatalogError> {
        let snapshot = self.read(context)?;
        IdentityVerifiedGeneration::verify_snapshot(snapshot, context).map_err(
            |error| match error {
                IdentityVerificationError::Control(error) => CatalogError::control(error),
                IdentityVerificationError::ResourceUnavailable => {
                    CatalogError::identity_resource_unavailable()
                }
                IdentityVerificationError::LegacyContract
                | IdentityVerificationError::MissingClaim => {
                    CatalogError::new(CatalogErrorKind::IdentityProofRequired)
                }
                IdentityVerificationError::InvalidGeneration
                | IdentityVerificationError::DuplicateClaim
                | IdentityVerificationError::IdentityMismatch(_)
                | IdentityVerificationError::ManifestMismatch
                | IdentityVerificationError::UnsupportedExtension
                | IdentityVerificationError::RecipeEncoding => {
                    CatalogError::new(CatalogErrorKind::Corrupt)
                }
            },
        )
    }

    fn with_indexed_connection<T>(
        &self,
        context: &GenerationContext<'_>,
        read: impl FnOnce(&Connection) -> Result<T, CatalogError>,
    ) -> Result<T, CatalogError> {
        require_indexed_contract(self.metadata)?;
        context.check().map_err(CatalogError::control)?;
        let connection = self
            .connection
            .lock()
            .map_err(|_| CatalogError::new(CatalogErrorKind::Storage))?;
        schema::install_generation_cancellation(&connection, context)?;
        let result = read(&connection)?;
        context.check().map_err(CatalogError::control)?;
        Ok(result)
    }
}

fn require_indexed_contract(metadata: GenerationMetadata) -> Result<(), CatalogError> {
    if metadata.contract_version() == GENERATION_CONTRACT_VERSION {
        Ok(())
    } else {
        Err(CatalogError::new(CatalogErrorKind::IdentityProofRequired))
    }
}

impl fmt::Debug for EphemeralOracleReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EphemeralOracleReader")
            .field("metadata", &self.metadata)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl GenerationReader for EphemeralOracleReader {
    type Error = CatalogError;

    fn metadata(&self) -> GenerationMetadata {
        self.metadata
    }

    fn stats(&self) -> GenerationStats {
        self.stats
    }

    fn file(
        &self,
        id: FileId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<FileRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::file(connection, self.metadata, id, context)
        })
    }

    fn entity(
        &self,
        id: SymbolId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<EntityRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::entity(connection, self.metadata, id, context)
        })
    }

    fn relations(
        &self,
        request: &RelationReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<RelationRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::relations(
                connection,
                self.metadata,
                self.stats.relations(),
                request,
                context,
            )
        })
    }

    fn occurrences(
        &self,
        request: &OccurrenceReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<OccurrenceRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::occurrences(
                connection,
                self.metadata,
                self.stats.occurrences(),
                request,
                context,
            )
        })
    }

    fn provenance(
        &self,
        id: FactId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ProvenanceRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::provenance(connection, self.metadata, id, context)
        })
    }

    fn coverage(
        &self,
        request: &CoverageReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<CoverageRecord>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::coverage(
                connection,
                self.metadata,
                self.stats.coverage(),
                request,
                context,
            )
        })
    }

    fn extensions(
        &self,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            indexed_read::extensions(
                connection,
                self.metadata,
                self.stats.extensions(),
                after,
                limit,
                context,
            )
        })
    }

    fn extensions_for_file(
        &self,
        file: FileId,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ReadPage<ExtensionEnvelope>>, Self::Error> {
        self.with_indexed_connection(context, |connection| {
            if !schema::supports_extension_file_reads(connection)? {
                return Ok(None);
            }
            indexed_read::extensions_for_file(
                connection,
                self.metadata,
                self.stats.extensions(),
                file,
                after,
                limit,
                context,
            )
            .map(Some)
        })
    }

    fn read_generation(
        &self,
        context: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, Self::Error> {
        self.read_verified(context)
    }
}

/// Stable, source-redacted catalog failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatalogErrorKind {
    /// Cooperative cancellation stopped work.
    Cancelled,
    /// A declared operation resource cap was exceeded.
    BudgetExceeded {
        /// Exhausted resource family.
        resource: GenerationResource,
        /// Safe observed count or byte total.
        observed: u64,
        /// Configured operation limit.
        limit: u64,
    },
    /// A new oracle target already existed.
    AlreadyExists,
    /// A required database did not exist.
    NotFound,
    /// The file belongs to another SQLite application.
    ForeignDatabase,
    /// The schema version is newer or otherwise incompatible.
    IncompatibleSchema,
    /// The persisted DDL checksum differs from the checked ledger.
    MigrationChecksumMismatch,
    /// SQLite or normalized IR integrity failed.
    Corrupt,
    /// SQLite remained busy past the bounded wait.
    Busy,
    /// The bundled SQLite version or compile options are unsupported.
    UnsupportedSqlite,
    /// SQLite refused a mandatory defensive setting.
    UnsupportedConfiguration,
    /// Critical extensions cannot be sealed without a persisted support policy.
    UnsupportedCriticalExtensions,
    /// The generation does not carry an accepted, validated identity proof.
    IdentityProofRequired,
    /// The complete RDF set requires logical reads instead of base materialization.
    PartitionedMaterializationRequired,
    /// The native boundary has no enabled private SQLite file implementation.
    UnsupportedPrivateFileBoundary,
    /// The database file is linked, non-regular, or not private.
    InsecureFile,
    /// Generation metadata or normalized IR was invalid.
    InvalidGeneration,
    /// An IO, SQLite, scalar-codec, or allocation operation failed.
    Storage,
}

/// Typed catalog failure with redacted `Debug` and `Display` output.
pub struct CatalogError {
    kind: CatalogErrorKind,
    source: Option<CatalogErrorSource>,
}

impl CatalogError {
    pub(crate) const fn new(kind: CatalogErrorKind) -> Self {
        Self { kind, source: None }
    }

    pub(crate) fn with_source(kind: CatalogErrorKind, source: CatalogErrorSource) -> Self {
        Self {
            kind,
            source: Some(source),
        }
    }

    pub(crate) fn control(error: GenerationControlError) -> Self {
        match error {
            GenerationControlError::Cancelled { .. } => Self::new(CatalogErrorKind::Cancelled),
            GenerationControlError::BudgetExceeded {
                resource,
                observed,
                limit,
            } => Self::new(CatalogErrorKind::BudgetExceeded {
                resource,
                observed,
                limit,
            }),
        }
    }

    pub(crate) fn invalid_generation(error: GenerationValidationError) -> Self {
        let kind = if matches!(error, GenerationValidationError::IndexResourceUnavailable) {
            CatalogErrorKind::Storage
        } else {
            CatalogErrorKind::InvalidGeneration
        };
        Self::with_source(kind, CatalogErrorSource::Generation(error))
    }

    pub(crate) fn corrupt_generation(error: GenerationValidationError) -> Self {
        let kind = if matches!(error, GenerationValidationError::IndexResourceUnavailable) {
            CatalogErrorKind::Storage
        } else {
            CatalogErrorKind::Corrupt
        };
        Self::with_source(kind, CatalogErrorSource::Generation(error))
    }

    fn identity_resource_unavailable() -> Self {
        Self::with_source(
            CatalogErrorKind::Storage,
            CatalogErrorSource::Identity(IdentityVerificationError::ResourceUnavailable),
        )
    }

    pub(crate) fn sqlite(error: rusqlite::Error) -> Self {
        let kind = match &error {
            rusqlite::Error::SqliteFailure(source, _)
                if matches!(
                    source.code,
                    rusqlite::ffi::ErrorCode::DatabaseBusy
                        | rusqlite::ffi::ErrorCode::DatabaseLocked
                ) =>
            {
                CatalogErrorKind::Busy
            }
            rusqlite::Error::SqliteFailure(source, _)
                if source.code == rusqlite::ffi::ErrorCode::OperationInterrupted =>
            {
                CatalogErrorKind::Cancelled
            }
            rusqlite::Error::SqliteFailure(source, _)
                if matches!(
                    source.code,
                    rusqlite::ffi::ErrorCode::DatabaseCorrupt
                        | rusqlite::ffi::ErrorCode::NotADatabase
                ) =>
            {
                CatalogErrorKind::Corrupt
            }
            _ => CatalogErrorKind::Storage,
        };
        Self::with_source(kind, CatalogErrorSource::Sqlite(error))
    }

    pub(crate) fn io(kind: CatalogErrorKind, error: io::Error) -> Self {
        Self::with_source(kind, CatalogErrorSource::Io(error))
    }

    pub(crate) fn json(error: serde_json::Error) -> Self {
        Self::with_source(CatalogErrorKind::Corrupt, CatalogErrorSource::Json(error))
    }

    /// Returns the stable matchable error category.
    #[must_use]
    pub const fn kind(&self) -> CatalogErrorKind {
        self.kind
    }
}

impl fmt::Debug for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CatalogError")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self.kind {
            CatalogErrorKind::Cancelled => "catalog operation was cancelled",
            CatalogErrorKind::BudgetExceeded { .. } => {
                "catalog operation exceeded its resource budget"
            }
            CatalogErrorKind::AlreadyExists => "oracle database already exists",
            CatalogErrorKind::NotFound => "oracle database was not found",
            CatalogErrorKind::ForeignDatabase => "database belongs to another application",
            CatalogErrorKind::IncompatibleSchema => "database schema is incompatible",
            CatalogErrorKind::MigrationChecksumMismatch => "database migration checksum is invalid",
            CatalogErrorKind::Corrupt => "database content is corrupt",
            CatalogErrorKind::Busy => "database is busy",
            CatalogErrorKind::UnsupportedSqlite => "bundled SQLite is unsupported",
            CatalogErrorKind::UnsupportedConfiguration => {
                "SQLite defensive configuration is unsupported"
            }
            CatalogErrorKind::UnsupportedCriticalExtensions => {
                "critical extensions are unsupported by this storage contract"
            }
            CatalogErrorKind::IdentityProofRequired => "generation identity proof is required",
            CatalogErrorKind::PartitionedMaterializationRequired => {
                "partitioned generation requires complete logical reads"
            }
            CatalogErrorKind::UnsupportedPrivateFileBoundary => {
                "private SQLite file boundary is unavailable"
            }
            CatalogErrorKind::InsecureFile => "database file is not private",
            CatalogErrorKind::InvalidGeneration => "generation data is invalid",
            CatalogErrorKind::Storage => "catalog storage operation failed",
        };
        formatter.write_str(message)
    }
}

impl Error for CatalogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

pub(crate) enum CatalogErrorSource {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    Generation(GenerationValidationError),
    Identity(IdentityVerificationError),
}

impl CatalogErrorSource {
    fn class(&self) -> &'static str {
        match self {
            Self::Io(source) => {
                let _ = source.kind();
                "io"
            }
            Self::Sqlite(source) => {
                let _ = source.sqlite_error_code();
                "sqlite"
            }
            Self::Json(source) => {
                let _ = source.classify();
                "json"
            }
            Self::Generation(source) => {
                let _ = std::mem::discriminant(source);
                "generation"
            }
            Self::Identity(source) => {
                let _ = std::mem::discriminant(source);
                "identity"
            }
        }
    }
}

impl fmt::Debug for CatalogErrorSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CatalogErrorSource")
            .field("class", &self.class())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CatalogErrorSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("redacted catalog error source")
    }
}

impl Error for CatalogErrorSource {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_workspace_failures_are_storage_not_invalid_or_corrupt() {
        type GenerationErrorMapper = fn(GenerationValidationError) -> CatalogError;
        let mappings: [(GenerationErrorMapper, CatalogErrorKind); 2] = [
            (
                CatalogError::invalid_generation,
                CatalogErrorKind::InvalidGeneration,
            ),
            (CatalogError::corrupt_generation, CatalogErrorKind::Corrupt),
        ];
        for (map_error, validation_kind) in mappings {
            let allocation = map_error(GenerationValidationError::IndexResourceUnavailable);
            assert_eq!(allocation.kind(), CatalogErrorKind::Storage);
            assert!(matches!(
                allocation.source.as_ref(),
                Some(CatalogErrorSource::Generation(
                    GenerationValidationError::IndexResourceUnavailable,
                ))
            ));
            assert!(allocation.source().is_some());

            let invalid = map_error(GenerationValidationError::OwnershipMismatch);
            assert_eq!(invalid.kind(), validation_kind);
            assert!(matches!(
                invalid.source.as_ref(),
                Some(CatalogErrorSource::Generation(
                    GenerationValidationError::OwnershipMismatch,
                ))
            ));
        }
    }

    #[test]
    fn identity_workspace_failure_retains_redacted_typed_source() {
        let error = CatalogError::identity_resource_unavailable();
        assert_eq!(error.kind(), CatalogErrorKind::Storage);
        assert!(matches!(
            error.source.as_ref(),
            Some(CatalogErrorSource::Identity(
                IdentityVerificationError::ResourceUnavailable,
            ))
        ));
        let source = error.source().expect("redacted typed source is retained");
        assert_eq!(source.to_string(), "redacted catalog error source");
        assert!(source.source().is_none());
    }

    #[test]
    fn generation_workspace_cancellation_keeps_cancelled_classification() {
        let error = CatalogError::control(GenerationControlError::Cancelled {
            reason: rootlight_cancel::CancellationReason::ClientRequest,
        });
        assert_eq!(error.kind(), CatalogErrorKind::Cancelled);
    }

    #[test]
    fn error_rendering_redacts_underlying_paths() {
        let secret_path = "repository-secret/source-body.rs";
        let error = CatalogError::io(
            CatalogErrorKind::Storage,
            io::Error::new(io::ErrorKind::PermissionDenied, secret_path),
        );

        assert!(!error.to_string().contains(secret_path));
        assert!(!format!("{error:?}").contains(secret_path));
        let source = error.source().expect("redacted source wrapper is retained");
        assert!(!source.to_string().contains(secret_path));
        assert!(source.source().is_none());
    }
}
