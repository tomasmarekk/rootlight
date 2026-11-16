//! Preserves parser-owned import literals across project File and Module records.
//! Only the enclosing Module identity is mapped; final resolution selects targets
//! from the current inventory and keeps package and build uncertainty separate.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, FileId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityKind, EntityRecord, ExtensionEnvelope,
    FactDomain, FactRef, FileRecord, IrLimits, NormalizedIrDocument, OccurrenceRecord,
    OccurrenceRole, OccurrenceTarget, ProducerKind, ProvenanceRecord, RelationEndpoint,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SkippedRegionReason, SourceRef, SourceSpan,
    TYPESCRIPT_MODULE_IMPORT_NAMESPACE, decode_symbol_identity_claim_envelope,
    decode_typescript_module_import_envelope, derive_occurrence_record_id,
};

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
};

const IMPORT: &str = "typescript.native_import.import";
const GAP: &str = "unresolved-import-target";

struct Frame<'a> {
    files: BTreeMap<FileId, Option<&'a FileRecord>>,
    modules: BTreeMap<FileId, Option<&'a EntityRecord>>,
    producers: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    claims: BTreeMap<SymbolId, Option<&'a ExtensionEnvelope>>,
    imports: BTreeMap<SourceSpan, Option<&'a ExtensionEnvelope>>,
    sites: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    gaps: BTreeMap<SourceSpan, Option<&'a SkippedRegion>>,
    related_occurrences: BTreeSet<FactId>,
}

impl<'a> Frame<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self {
            files: BTreeMap::new(),
            modules: BTreeMap::new(),
            producers: BTreeMap::new(),
            claims: BTreeMap::new(),
            imports: BTreeMap::new(),
            sites: BTreeMap::new(),
            gaps: BTreeMap::new(),
            related_occurrences: BTreeSet::new(),
        };
        for file in &document.files {
            check_cancellation(cancellation)?;
            insert(&mut frame.files, file.id, file);
        }
        let mut modules = BTreeSet::new();
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            if entity.language == "typescript"
                && entity.kind == EntityKind::Module
                && let Some(ContainerRef::File(file)) = entity.container
            {
                insert(&mut frame.modules, file, entity);
                modules.insert(entity.id);
            }
        }
        for producer in &document.provenance {
            check_cancellation(cancellation)?;
            insert(&mut frame.producers, producer.id, producer);
        }
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE {
                let source = envelope
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                insert(&mut frame.imports, source.span(), envelope);
            } else if envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice()
                && modules.contains(symbol)
            {
                insert(&mut frame.claims, *symbol, envelope);
            }
        }
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if site.role == OccurrenceRole::ImportUse {
                insert(&mut frame.sites, site.source.span(), site);
            }
        }
        for gap in &document.skipped_regions {
            check_cancellation(cancellation)?;
            if gap.domain == FactDomain::Relations && gap.detail == GAP {
                insert(&mut frame.gaps, gap.source.span(), gap);
            }
        }
        for edge in &document.relations {
            check_cancellation(cancellation)?;
            for endpoint in [edge.subject, edge.object] {
                if let RelationEndpoint::Occurrence(id) = endpoint {
                    frame.related_occurrences.insert(id);
                }
            }
        }
        Ok(frame)
    }

    fn module(&self, file: &FileRecord, native: bool) -> Result<&'a EntityRecord, FirstSliceError> {
        let module = required(&self.modules, &file.id)?;
        let producer = required(&self.producers, &file.provenance)?;
        let full = file
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let claim_envelope = required(&self.claims, &module.id)?;
        let claim = decode_symbol_identity_claim_envelope(claim_envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        let mut container = vec![1];
        container.extend_from_slice(file.id.as_bytes());
        if file.language != "typescript"
            || full.repository() != file.repository
            || full.generation() != file.generation
            || full.span().file() != file.id
            || full.content_hash() != file.content_hash
            || full.span().start_byte() != 0
            || full.span().end_byte() != file.byte_length
            || module.repository != file.repository
            || module.generation != file.generation
            || module.provenance != file.provenance
            || module.evidence.source.as_ref() != Some(full)
            || module.canonical_name != file.path
            || module.display_name != file.path
            || module.qualified_name != file.path
            || !module.flags.contains(&EntityFlag::Synthetic)
            || producer.repository != file.repository
            || producer.generation != file.generation
            || producer.language != "typescript"
            || module.tier != producer.tier
            || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
            || !(producer.producer_kind == ProducerKind::Parser
                && producer.tier == AnalysisTier::TierD
                || !native
                    && producer.producer_kind == ProducerKind::Derivation
                    && producer.tier == AnalysisTier::TierB
                    && producer.rule.as_deref() == Some("rootlight.project-structural.v1"))
            || !producer
                .input_sources
                .iter()
                .any(|source| same_source(source, full))
            || !producer
                .evidence_sources
                .iter()
                .any(|source| same_source(source, full))
            || claim_envelope.repository != file.repository
            || claim_envelope.generation != file.generation
            || claim_envelope.provenance != module.provenance
            || claim_envelope.evidence.source != module.evidence.source
            || claim.symbol != module.id
            || claim.derived_symbol() != module.id
            || claim.repository != module.repository
            || claim.language != module.language
            || claim.kind != EntityKind::Module
            || claim.container != module.container
            || claim.container_identity != container
            || claim.declared_identity != file.path
            || !claim.signature_discriminator.is_empty()
            || claim.build_context_discriminator != producer.build_context.digest().as_bytes()
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(module)
    }
}

/// Keeps canonical native import evidence without importing native target identities.
/// Returns consumed native sites so generic closure cannot restore their old owner.
///
/// # Errors
/// Returns identity, cancellation, or resource failures before appending the bundle.
pub(super) fn retain(
    project: &mut NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactRef>, FirstSliceError> {
    check_cancellation(cancellation)?;
    let mut input_count = 0;
    let mut active = Vec::new();
    for document in structural {
        check_cancellation(cancellation)?;
        input_count = checked_resource_length(
            input_count,
            super::normalized_record_count(document)?,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        let mut imports = false;
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            imports |= envelope.namespace == TYPESCRIPT_MODULE_IMPORT_NAMESPACE;
        }
        if imports {
            active.try_reserve(1).map_err(|_| FirstSliceError::Limits)?;
            active.push(document);
        }
    }
    if active.is_empty() {
        return Ok(BTreeSet::new());
    }
    let current = Frame::new(project, cancellation)?;
    let mut envelopes = BTreeMap::new();
    let mut producers = BTreeMap::new();
    let mut gaps = BTreeMap::new();
    let mut sites = Vec::new();
    let mut consumed = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for document in active {
        check_cancellation(cancellation)?;
        if document.repository != project.repository || document.generation != project.generation {
            return Err(FirstSliceError::Identity);
        }
        let native = Frame::new(document, cancellation)?;
        for envelope in native.imports.values() {
            check_cancellation(cancellation)?;
            let envelope = envelope.ok_or(FirstSliceError::Identity)?;
            decode_typescript_module_import_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            let source = envelope
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if !seen.insert(source.span()) {
                return Err(FirstSliceError::Identity);
            }
            let file = required(&native.files, &source.span().file())?;
            let current_file = required(&current.files, &file.id)?;
            let module = native.module(file, true)?;
            let current_module = current.module(current_file, false)?;
            let producer = required(&native.producers, &file.provenance)?;
            let site = required(&native.sites, &source.span())?;
            let gap = required(&native.gaps, &source.span())?;
            if envelope.repository != project.repository
                || envelope.generation != project.generation
                || envelope.provenance != file.provenance
                || file.path != current_file.path
                || file.content_hash != current_file.content_hash
                || file.byte_length != current_file.byte_length
                || !same_source(
                    file.evidence
                        .source
                        .as_ref()
                        .ok_or(FirstSliceError::Identity)?,
                    current_file
                        .evidence
                        .source
                        .as_ref()
                        .ok_or(FirstSliceError::Identity)?,
                )
                || source.content_hash() != file.content_hash
                || source.span().end_byte() > file.byte_length
                || site.repository != document.repository
                || site.generation != document.generation
                || site.file != file.id
                || site.source != *source
                || site.syntax_kind != IMPORT
                || site.provenance != envelope.provenance
                || site.confidence.get() != 900
                || site.enclosing != Some(module.id)
                || site.evidence.source.as_ref() != Some(source)
                || !site.evidence.derivation.is_empty()
                || site.target
                    != (OccurrenceTarget::Unresolved {
                        text_hash: site.syntactic_text_hash,
                    })
                || derive_occurrence_record_id(site).ok() != Some(site.id)
                || native.related_occurrences.contains(&site.id)
                || gap.repository != document.repository
                || gap.generation != document.generation
                || gap.provenance != producer.id
                || gap.reason != SkippedRegionReason::UnsupportedConstruct
                || gap.source != *source
                || gap.evidence.source.as_ref() != Some(source)
                || !gap.evidence.derivation.is_empty()
                || rootlight_ir::derive_skipped_region_id(gap).ok() != Some(gap.id)
            {
                return Err(FirstSliceError::Identity);
            }
            let mut retained = site.clone();
            retained.enclosing = Some(current_module.id);
            retained.id =
                derive_occurrence_record_id(&retained).map_err(|_| FirstSliceError::Identity)?;
            match current.sites.get(&source.span()) {
                Some(Some(existing)) if **existing == retained => {}
                Some(_) => return Err(FirstSliceError::Identity),
                None => sites.push(retained),
            }
            match current.imports.get(&source.span()) {
                Some(Some(existing)) if *existing == envelope => {}
                Some(_) => return Err(FirstSliceError::Identity),
                None => {
                    envelopes.insert(envelope.id, envelope);
                }
            }
            match current.producers.get(&producer.id) {
                Some(Some(existing)) if *existing == producer => {}
                Some(_) => return Err(FirstSliceError::Identity),
                None => {
                    producers.insert(producer.id, producer);
                }
            }
            match current.gaps.get(&source.span()) {
                Some(Some(existing)) if *existing == gap => {}
                Some(_) => return Err(FirstSliceError::Identity),
                None => {
                    gaps.insert(gap.id, gap);
                }
            }
            consumed.insert(FactRef::Fact(site.id));
        }
    }
    checked_resource_length(
        project.occurrences.len(),
        sites.len(),
        limits.max_occurrences,
        FirstSliceResource::Occurrences,
    )?;
    checked_resource_length(
        project.extensions.len(),
        envelopes.len(),
        limits.max_extensions,
        FirstSliceResource::Extensions,
    )?;
    checked_resource_length(
        project.provenance.len(),
        producers.len(),
        limits.max_provenance_records,
        FirstSliceResource::Provenance,
    )?;
    checked_resource_length(
        project.skipped_regions.len(),
        gaps.len(),
        limits.max_skipped_regions,
        FirstSliceResource::SkippedRegions,
    )?;
    let additions = sites
        .len()
        .checked_add(envelopes.len())
        .and_then(|n| n.checked_add(producers.len()))
        .and_then(|n| n.checked_add(gaps.len()))
        .ok_or(FirstSliceError::Limits)?;
    checked_resource_length(
        super::normalized_record_count(project)?,
        additions,
        limits.max_total_records,
        FirstSliceResource::Records,
    )?;
    let mut bytes = super::extension_payload_bytes(project.extensions.iter())?;
    for envelope in envelopes.values() {
        check_cancellation(cancellation)?;
        let mut encoded = crate::SerializedSizeCounter::default();
        serde_json::to_writer(&mut encoded, envelope).map_err(|_| FirstSliceError::Limits)?;
        checked_resource_length(
            0,
            usize::try_from(encoded.bytes).map_err(|_| FirstSliceError::Limits)?,
            limits.max_extension_envelope_bytes,
            FirstSliceResource::ExtensionBytes,
        )?;
        checked_resource_length(
            0,
            envelope.payload.len(),
            limits.max_extension_payload_bytes,
            FirstSliceResource::ExtensionBytes,
        )?;
        bytes = checked_resource_length(
            bytes,
            envelope.payload.len(),
            limits.max_total_extension_bytes,
            FirstSliceResource::ExtensionBytes,
        )?;
    }
    project
        .occurrences
        .try_reserve_exact(sites.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .extensions
        .try_reserve_exact(envelopes.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .provenance
        .try_reserve_exact(producers.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .skipped_regions
        .try_reserve_exact(gaps.len())
        .map_err(|_| FirstSliceError::Limits)?;
    check_cancellation(cancellation)?;
    project.occurrences.extend(sites);
    project.extensions.extend(envelopes.into_values().cloned());
    project.provenance.extend(producers.into_values().cloned());
    project.skipped_regions.extend(gaps.into_values().cloned());
    Ok(consumed)
}

fn insert<'a, K: Ord, T>(map: &mut BTreeMap<K, Option<&'a T>>, key: K, record: &'a T) {
    map.entry(key)
        .and_modify(|entry| *entry = None)
        .or_insert(Some(record));
}

fn required<'a, K: Ord, T>(
    map: &BTreeMap<K, Option<&'a T>>,
    key: &K,
) -> Result<&'a T, FirstSliceError> {
    map.get(key)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.span() == right.span()
        && left.content_hash() == right.content_hash()
}
