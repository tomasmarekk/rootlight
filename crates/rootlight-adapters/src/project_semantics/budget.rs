//! Admission before project collections retain expanded syntax or IR records.
//! Work reservations use the negotiated nested-item allowance separately from
//! reported output usage; refusal aborts the transaction before publication.

use std::{cell::Cell, io};

use rootlight_adapter_sdk::{AnalysisLimits, StreamLimits};
use rootlight_ir::{
    IrDocumentUsage, IrDocumentUsageError, IrDocumentValidationError, IrLimits,
    NormalizedIrDocument,
};

use super::*;

#[derive(Default)]
pub(super) struct ProjectBudget {
    raw: IrDocumentUsage,
    stream: StreamUsage,
    pending: StreamUsage,
    completed_batches: usize,
    work: Cell<usize>,
}

#[derive(Default)]
pub(super) struct ParsedAdmission {
    nodes: usize,
}

impl ParsedAdmission {
    pub(super) fn admit(
        &mut self,
        resources: ResourceUsage,
        limits: &AnalysisLimits,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        cancellation.check()?;
        let nodes = self
            .nodes
            .checked_add(resources.syntax_nodes())
            .ok_or(SinkError::AccountingOverflow)?;
        require(ResourceKind::SyntaxNodes, nodes, limits.max_syntax_nodes())?;
        require(
            ResourceKind::SyntaxDepth,
            resources.max_syntax_depth(),
            limits.max_syntax_depth(),
        )?;
        self.nodes = nodes;
        Ok(())
    }
}

impl ProjectBudget {
    pub(super) fn replace_output_usage(&mut self, current: Self) {
        self.raw = current.raw;
        self.stream = current.stream;
        self.pending = current.pending;
        self.completed_batches = current.completed_batches;
    }

    pub(super) fn remaining_work(&self, limits: &AnalysisLimits) -> usize {
        limits
            .ir()
            .max_total_nested_items
            .saturating_sub(self.work.get())
    }

    pub(super) fn expand(
        &self,
        count: usize,
        limits: &AnalysisLimits,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        cancellation.check()?;
        let next = self
            .work
            .get()
            .checked_add(count)
            .ok_or(SinkError::AccountingOverflow)?;
        require(
            ResourceKind::NestedItems,
            next,
            limits.ir().max_total_nested_items,
        )?;
        self.work.set(next);
        Ok(())
    }

    pub(super) fn admit_record(
        &mut self,
        record: IrRecord,
        anchor: &SourceRef,
        limits: &AnalysisLimits,
        cancellation: &Cancellation,
    ) -> Result<IrRecord, AdapterError> {
        cancellation.check()?;
        if let IrRecord::Extension(envelope) = &record {
            let mut counter = EnvelopeBytes {
                bytes: 0,
                limit: limits.ir().max_extension_envelope_bytes,
                cancellation,
            };
            if serde_json::to_writer(&mut counter, envelope).is_err() {
                cancellation.check()?;
                require(ResourceKind::ExtensionBytes, counter.bytes, counter.limit)?;
                return Err(SinkError::InvalidIr.into());
            }
        }
        let (record, raw) = measure_record(record, anchor, limits.ir(), cancellation)?;
        let next_raw = self
            .raw
            .clone()
            .checked_add(raw, limits.ir())
            .map_err(|error| usage_error(error, cancellation))?;
        let item = IrBatch::new(0, vec![record.clone()]).usage(limits.ir())?;
        let sum = combine_batch_usage(self.stream, item)?;
        let mut pending = combine_batch_usage(self.pending, item)?;
        let mut completed = self.completed_batches;
        if self.pending.records() != 0 && !fits_batch(pending, limits.ir_stream()) {
            completed = completed
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
            pending = item;
        }
        let batches = completed
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        // Packing matches emit_records; singleton measurement itself does not
        // consume a transport batch.
        let next_stream = StreamUsage::new(
            batches,
            sum.records(),
            sum.output_bytes(),
            sum.diagnostics(),
            sum.diagnostic_bytes(),
            sum.string_bytes(),
        );
        check_stream(next_stream, limits.ir_stream())?;
        check_batch(pending, limits.ir_stream())?;
        self.raw = next_raw;
        self.stream = next_stream;
        self.pending = pending;
        self.completed_batches = completed;
        Ok(record)
    }
}

pub(super) fn require(
    resource: ResourceKind,
    observed: usize,
    limit: usize,
) -> Result<(), AdapterError> {
    if observed > limit {
        return Err(SinkError::StreamLimit {
            resource,
            observed,
            limit,
        }
        .into());
    }
    Ok(())
}

fn check_stream(usage: StreamUsage, limits: &StreamLimits) -> Result<(), AdapterError> {
    for (resource, observed, limit) in [
        (ResourceKind::Batches, usage.batches(), limits.max_batches()),
        (ResourceKind::Records, usage.records(), limits.max_records()),
        (
            ResourceKind::OutputBytes,
            usage.output_bytes(),
            limits.max_output_bytes(),
        ),
        (
            ResourceKind::Diagnostics,
            usage.diagnostics(),
            limits.max_diagnostics(),
        ),
        (
            ResourceKind::DiagnosticBytes,
            usage.diagnostic_bytes(),
            limits.max_diagnostic_bytes(),
        ),
        (
            ResourceKind::StringBytes,
            usage.string_bytes(),
            limits.max_string_bytes(),
        ),
    ] {
        require(resource, observed, limit)?;
    }
    Ok(())
}

fn fits_batch(usage: StreamUsage, limits: &StreamLimits) -> bool {
    let batch = limits.batch();
    usage.records() <= batch.max_records()
        && usage.output_bytes() <= batch.max_output_bytes()
        && usage.diagnostics() <= batch.max_diagnostics()
        && usage.diagnostic_bytes() <= batch.max_diagnostic_bytes()
}

fn check_batch(usage: StreamUsage, limits: &StreamLimits) -> Result<(), AdapterError> {
    let batch = limits.batch();
    for (resource, observed, limit) in [
        (ResourceKind::Records, usage.records(), batch.max_records()),
        (
            ResourceKind::OutputBytes,
            usage.output_bytes(),
            batch.max_output_bytes(),
        ),
        (
            ResourceKind::Diagnostics,
            usage.diagnostics(),
            batch.max_diagnostics(),
        ),
        (
            ResourceKind::DiagnosticBytes,
            usage.diagnostic_bytes(),
            batch.max_diagnostic_bytes(),
        ),
    ] {
        if observed > limit {
            return Err(SinkError::BatchLimit {
                resource,
                observed,
                limit,
            }
            .into());
        }
    }
    Ok(())
}

fn measure_record(
    record: IrRecord,
    anchor: &SourceRef,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(IrRecord, IrDocumentUsage), AdapterError> {
    let mut document = NormalizedIrDocument::empty(anchor.repository(), anchor.generation());
    macro_rules! measure {
        ($field:ident, $variant:ident, $value:ident) => {{
            document.$field.push($value);
            let usage = IrDocumentUsage::measure_with_checkpoint(&document, limits, || {
                cancellation.check().is_ok()
            })
            .map_err(|error| usage_error(error, cancellation))?;
            let value = document.$field.pop().ok_or(SinkError::InvalidIr)?;
            (IrRecord::$variant(value), usage)
        }};
    }
    Ok(match record {
        IrRecord::File(value) => measure!(files, File, value),
        IrRecord::Entity(value) => {
            document.version = value.kind.minimum_ir_version();
            measure!(entities, Entity, value)
        }
        IrRecord::Occurrence(value) => measure!(occurrences, Occurrence, value),
        IrRecord::Relation(value) => measure!(relations, Relation, value),
        IrRecord::Provenance(value) => measure!(provenance, Provenance, value),
        IrRecord::SourceMapping(value) => measure!(source_mappings, SourceMapping, value),
        IrRecord::Coverage(value) => measure!(coverage_records, Coverage, value),
        IrRecord::SkippedRegion(value) => measure!(skipped_regions, SkippedRegion, value),
        IrRecord::Diagnostic(value) => measure!(diagnostics, Diagnostic, value),
        IrRecord::Extension(value) => measure!(extensions, Extension, value),
        _ => return Err(SinkError::InvalidIr.into()),
    })
}

fn usage_error(error: IrDocumentUsageError, cancellation: &Cancellation) -> AdapterError {
    use IrDocumentValidationError as Error;
    let (resource, observed, limit) = match error {
        IrDocumentUsageError::Interrupted => {
            return cancellation
                .check()
                .err()
                .map_or_else(|| SinkError::InvalidIr.into(), AdapterError::from);
        }
        IrDocumentUsageError::AccountingOverflow => return SinkError::AccountingOverflow.into(),
        IrDocumentUsageError::Validation(Error::CollectionLimit {
            collection,
            observed,
            limit,
        }) => {
            let resource = match collection {
                "diagnostics" => ResourceKind::Diagnostics,
                "files" | "entities" | "occurrences" | "relations" | "provenance"
                | "source_mappings" | "coverage_records" | "skipped_regions" | "extensions" => {
                    ResourceKind::Records
                }
                _ => ResourceKind::NestedItems,
            };
            (resource, observed, limit)
        }
        IrDocumentUsageError::Validation(Error::TotalRecordLimit { observed, limit }) => {
            (ResourceKind::Records, observed, limit)
        }
        IrDocumentUsageError::Validation(Error::TotalNestedItemLimit { observed, limit }) => {
            (ResourceKind::NestedItems, observed, limit)
        }
        IrDocumentUsageError::Validation(
            Error::StringLimit {
                observed, limit, ..
            }
            | Error::TotalStringLimit { observed, limit },
        ) => (ResourceKind::StringBytes, observed, limit),
        IrDocumentUsageError::Validation(
            Error::ExtensionPayloadLimit {
                observed, limit, ..
            }
            | Error::TotalExtensionBytesLimit { observed, limit },
        ) => (ResourceKind::ExtensionBytes, observed, limit),
        IrDocumentUsageError::Validation(
            Error::DiagnosticMessageLimit {
                observed, limit, ..
            }
            | Error::TotalDiagnosticBytesLimit { observed, limit },
        ) => (ResourceKind::DiagnosticBytes, observed, limit),
        IrDocumentUsageError::Validation(_) => return SinkError::InvalidIr.into(),
    };
    SinkError::StreamLimit {
        resource,
        observed,
        limit,
    }
    .into()
}

struct EnvelopeBytes<'a> {
    bytes: usize,
    limit: usize,
    cancellation: &'a Cancellation,
}

impl io::Write for EnvelopeBytes<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.cancellation
            .check()
            .map_err(|_| io::Error::other("extension measurement cancelled"))?;
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("extension size accounting overflow"))?;
        if self.bytes > self.limit {
            return Err(io::Error::other(
                "extension envelope exceeds negotiated limit",
            ));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
