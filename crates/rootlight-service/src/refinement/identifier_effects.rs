//! Reconciles native effect ownership with retained source-equivalent declarations.
//! Native certificates remain authoritative for operations; project identities own
//! declarations already present in the composed document.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityRecord, ExtensionEnvelope, FactRef, FileRecord,
    LEXICAL_EXTENSION_NAMESPACE, LEXICAL_EXTENSION_VERSION, LEXICAL_SUMMARY_BATCH_VERSION,
    NormalizedIrDocument, OccurrenceRecord, ProducerKind, ProvenanceRecord, RelationEndpoint,
    RelationRecord, SYMBOL_IDENTITY_CLAIM_NAMESPACE, SourceRef, SourceSpan,
    decode_lexical_evidence_envelope, decode_lexical_summary_batch_envelope,
    decode_symbol_identity_claim_envelope, derive_occurrence_record_id,
    derive_provenance_record_id, derive_relation_record_id, new_lexical_evidence_envelope,
    new_lexical_summary_batch_envelope, rebind_lexical_evidence_subject,
};

use super::{Cancellation, FirstSliceError, Record, check_cancellation, records};

/// Retains native certificates while reconciling proven project owner identities.
#[derive(Default)]
pub(super) struct Overrides {
    occurrences: BTreeMap<FactRef, OccurrenceRecord>,
    relations: BTreeMap<FactRef, RelationRecord>,
    extensions: BTreeMap<FactRef, ExtensionEnvelope>,
    original_keys: BTreeMap<FactRef, FactRef>,
}

impl Overrides {
    /// Reuses one authenticated source owner without importing a native declaration copy.
    ///
    /// Ambiguous owners retain native ownership. A graph requiring unsupported
    /// dependent-identity rewriting also keeps its original owner and certificates.
    /// Malformed identity claims and cancellation return a typed error.
    pub(super) fn new(
        project: &NormalizedIrDocument,
        index: &BTreeMap<FactRef, Record<'_>>,
        available: &BTreeSet<FactRef>,
        owned_sites: &BTreeSet<FactRef>,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut output = Self::default();
        let mut missing_owner = false;
        for key in owned_sites {
            check_cancellation(cancellation)?;
            if matches!(index.get(key), Some(Record::Occurrence(site))
                if site.enclosing.is_some_and(|owner| !available.contains(&FactRef::Entity(owner))))
            {
                missing_owner = true;
                break;
            }
        }
        if !missing_owner {
            return Ok(output);
        }
        let current = Frame::new(
            project.repository,
            project.generation,
            records(project),
            cancellation,
        )?;
        let native = Frame::new(
            project.repository,
            project.generation,
            index.values().copied(),
            cancellation,
        )?;
        let mut owners = BTreeMap::new();
        let mut original_owners = BTreeMap::new();
        for key in owned_sites {
            check_cancellation(cancellation)?;
            let Some(Record::Occurrence(site)) = index.get(key).copied() else {
                return Err(FirstSliceError::Identity);
            };
            let Some(owner) = site.enclosing else {
                continue;
            };
            if current.entities.contains_key(&owner) {
                continue;
            }
            let original = native.entity(owner, true, cancellation)?;
            let full = site
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if original
                .evidence
                .source
                .as_ref()
                .is_none_or(|source| !contains(source, full))
            {
                return Err(FirstSliceError::Identity);
            }
            let mapped = if let Some(mapped) = owners.get(&owner) {
                *mapped
            } else {
                let mapped = current.map_owner(&native, original, cancellation)?;
                owners.insert(owner, mapped);
                mapped
            };
            let Some(mapped) = mapped else {
                continue;
            };
            let mut occurrence = site.clone();
            occurrence.enclosing = Some(mapped);
            occurrence.id =
                derive_occurrence_record_id(&occurrence).map_err(|_| FirstSliceError::Identity)?;
            original_owners.insert(*key, owner);
            output.occurrences.insert(*key, occurrence);
        }
        if output.occurrences.is_empty() {
            return Ok(output);
        }

        let mut dependent_inputs = BTreeMap::new();
        for (key, record) in index {
            check_cancellation(cancellation)?;
            if !can_rebind_occurrence_dependency(*record) {
                continue;
            }
            let mut inputs = BTreeSet::new();
            record.dependencies(|dependency| {
                if output.occurrences.contains_key(&dependency) {
                    inputs.insert(dependency);
                }
            });
            if !inputs.is_empty() {
                dependent_inputs.insert(*key, inputs);
            }
        }
        let mut blocked = BTreeSet::new();
        let mut derived_keys = BTreeMap::new();
        for (key, occurrence) in &output.occurrences {
            check_cancellation(cancellation)?;
            if let Some(previous) = derived_keys.insert(FactRef::Fact(occurrence.id), *key) {
                blocked.extend([previous, *key]);
            }
        }
        for record in index.values() {
            check_cancellation(cancellation)?;
            record.dependencies(|dependency| {
                if !can_rebind_occurrence_dependency(*record)
                    && output.occurrences.contains_key(&dependency)
                {
                    blocked.insert(dependency);
                }
                if let Some(inputs) = dependent_inputs.get(&dependency) {
                    blocked.extend(inputs);
                }
            });
        }
        // Other dependent records can carry their own identity-bearing payloads.
        // Preserve the native graph instead of rewriting only part of its closure.
        let blocked_owners = blocked
            .iter()
            .filter_map(|key| original_owners.get(key).copied())
            .collect::<BTreeSet<_>>();
        output.occurrences.retain(|key, _| {
            !original_owners
                .get(key)
                .is_some_and(|owner| blocked_owners.contains(owner))
        });
        let replacements = output
            .occurrences
            .iter()
            .map(|(old, site)| (*old, FactRef::Fact(site.id)))
            .collect::<BTreeMap<_, _>>();
        for (key, _) in dependent_inputs {
            check_cancellation(cancellation)?;
            let original = match index.get(&key).copied() {
                Some(Record::Relation(relation)) => relation,
                Some(Record::Extension(extension)) => {
                    if let Some(extension) =
                        rebound_summary(extension, &replacements, cancellation)?
                    {
                        output.extensions.insert(key, extension);
                    }
                    continue;
                }
                _ => return Err(FirstSliceError::Identity),
            };
            let mut relation = original.clone();
            for endpoint in [&mut relation.subject, &mut relation.object] {
                if let RelationEndpoint::Occurrence(id) = endpoint
                    && let Some(FactRef::Fact(replacement)) = replacements.get(&FactRef::Fact(*id))
                {
                    *id = *replacement;
                }
            }
            for dependency in &mut relation.evidence.derivation {
                check_cancellation(cancellation)?;
                if let Some(replacement) = replacements.get(dependency) {
                    *dependency = *replacement;
                }
            }
            if relation != *original {
                if derive_relation_record_id(original).ok() != Some(original.id) {
                    return Err(FirstSliceError::Identity);
                }
                relation.evidence.derivation.sort_unstable();
                relation.evidence.derivation.dedup();
                relation.id =
                    derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
                output.relations.insert(key, relation);
            }
        }
        for (key, site) in &output.occurrences {
            check_cancellation(cancellation)?;
            output.original_keys.insert(FactRef::Fact(site.id), *key);
        }
        for (key, relation) in &output.relations {
            check_cancellation(cancellation)?;
            output
                .original_keys
                .insert(FactRef::Fact(relation.id), *key);
        }
        for (key, extension) in &output.extensions {
            check_cancellation(cancellation)?;
            output
                .original_keys
                .insert(FactRef::Fact(extension.id), *key);
        }
        Ok(output)
    }

    /// Selects an owner-reconciled record while retaining its original closure key.
    pub(super) fn record<'a>(&'a self, key: &FactRef, original: Record<'a>) -> Record<'a> {
        if let Some(site) = self.occurrences.get(key) {
            Record::Occurrence(site)
        } else if let Some(relation) = self.relations.get(key) {
            Record::Relation(relation)
        } else if let Some(extension) = self.extensions.get(key) {
            Record::Extension(extension)
        } else {
            original
        }
    }

    /// Maps rewritten dependencies back to the immutable native graph's lookup keys.
    pub(super) fn original_key(&self, key: FactRef) -> FactRef {
        self.original_keys.get(&key).copied().unwrap_or(key)
    }
}

fn can_rebind_occurrence_dependency(record: Record<'_>) -> bool {
    matches!(record, Record::Relation(_))
        || matches!(record, Record::Extension(extension)
            if extension.namespace == LEXICAL_EXTENSION_NAMESPACE
                && matches!(extension.version.as_str(), LEXICAL_EXTENSION_VERSION | LEXICAL_SUMMARY_BATCH_VERSION))
}

fn rebound_summary(
    original: &ExtensionEnvelope,
    replacements: &BTreeMap<FactRef, FactRef>,
    cancellation: &Cancellation,
) -> Result<Option<ExtensionEnvelope>, FirstSliceError> {
    let batch = original.version == LEXICAL_SUMMARY_BATCH_VERSION;
    let mut children = if batch {
        decode_lexical_summary_batch_envelope(original).map_err(|_| FirstSliceError::Identity)?
    } else {
        vec![original.clone()]
    };
    let mut changed = false;
    for child in &mut children {
        check_cancellation(cancellation)?;
        let evidence =
            decode_lexical_evidence_envelope(child).map_err(|_| FirstSliceError::Identity)?;
        let Some(&subject) = replacements.get(&evidence.subject()) else {
            continue;
        };
        let evidence = rebind_lexical_evidence_subject(&evidence, subject)
            .map_err(|_| FirstSliceError::Identity)?;
        let source = child
            .evidence
            .source
            .clone()
            .ok_or(FirstSliceError::Identity)?;
        *child = new_lexical_evidence_envelope(
            child.repository,
            child.generation,
            child.provenance,
            source,
            &evidence,
        )
        .map_err(|_| FirstSliceError::Identity)?;
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    if batch {
        let updated =
            new_lexical_summary_batch_envelope(&children).map_err(|_| FirstSliceError::Identity)?;
        Ok(Some(updated))
    } else {
        Ok(children.pop())
    }
}

struct Frame<'a> {
    repository: RepositoryId,
    generation: GenerationId,
    files: BTreeMap<FileId, Option<&'a FileRecord>>,
    entities: BTreeMap<SymbolId, Option<&'a EntityRecord>>,
    sources: BTreeMap<SourceSpan, Vec<&'a EntityRecord>>,
    producers: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    claims: BTreeMap<SymbolId, Option<&'a ExtensionEnvelope>>,
}

impl<'a> Frame<'a> {
    fn new(
        repository: RepositoryId,
        generation: GenerationId,
        rows: impl Iterator<Item = Record<'a>>,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self {
            repository,
            generation,
            files: BTreeMap::new(),
            entities: BTreeMap::new(),
            sources: BTreeMap::new(),
            producers: BTreeMap::new(),
            claims: BTreeMap::new(),
        };
        for row in rows {
            check_cancellation(cancellation)?;
            match row {
                Record::File(file) => insert(&mut frame.files, file.id, file),
                Record::Entity(entity) => {
                    insert(&mut frame.entities, entity.id, entity);
                    if let Some(source) = &entity.evidence.source {
                        frame.sources.entry(source.span()).or_default().push(entity);
                    }
                }
                Record::Provenance(producer) => {
                    insert(&mut frame.producers, producer.id, producer);
                }
                Record::Extension(envelope)
                    if envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE =>
                {
                    if let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice() {
                        insert(&mut frame.claims, *symbol, envelope);
                    }
                }
                _ => {}
            }
        }
        Ok(frame)
    }

    fn entity(
        &self,
        symbol: SymbolId,
        native: bool,
        cancellation: &Cancellation,
    ) -> Result<&'a EntityRecord, FirstSliceError> {
        check_cancellation(cancellation)?;
        let entity = required(&self.entities, &symbol)?;
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let file = required(&self.files, &full.span().file())?;
        let producer = required(&self.producers, &entity.provenance)?;
        let envelope = required(&self.claims, &symbol)?;
        let claim = decode_symbol_identity_claim_envelope(envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        check_cancellation(cancellation)?;
        if entity.repository != self.repository
            || entity.generation != self.generation
            || full.repository() != self.repository
            || full.generation() != self.generation
            || file.repository != self.repository
            || file.generation != self.generation
            || full.content_hash() != file.content_hash
            || full.span().end_byte() > file.byte_length
            || producer.repository != self.repository
            || producer.generation != self.generation
            || entity.tier != producer.tier
            || !(producer.language == file.language
                || !native && producer.language == entity.language)
            || native
                && (producer.producer_kind != ProducerKind::Parser
                    || producer.tier != AnalysisTier::TierD
                    || producer.rule.is_some()
                    || !producer.derivation_parents.is_empty())
            || derive_provenance_record_id(producer).ok() != Some(producer.id)
            || !producer
                .input_sources
                .iter()
                .any(|input| contains(input, full))
            || envelope.repository != self.repository
            || envelope.generation != self.generation
            || envelope.provenance != entity.provenance
            || envelope.evidence.source != entity.evidence.source
            || claim.symbol != symbol
            || claim.derived_symbol() != symbol
            || claim.repository != entity.repository
            || claim.language != entity.language
            || claim.kind != entity.kind
            || claim.container != entity.container
            || claim.declared_identity != entity.canonical_name
            || claim.build_context_discriminator != producer.build_context.digest().as_bytes()
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(entity)
    }

    fn map_owner(
        &self,
        native: &Self,
        original: &EntityRecord,
        cancellation: &Cancellation,
    ) -> Result<Option<SymbolId>, FirstSliceError> {
        let source = original
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let mut retained = None;
        if let Some(candidates) = self.sources.get(&source.span()) {
            for candidate in candidates {
                check_cancellation(cancellation)?;
                if same_declaration(original, candidate) && retained.replace(*candidate).is_some() {
                    return Ok(None);
                }
            }
        }
        let Some(retained) = retained else {
            return Ok(None);
        };
        let mut pair = Some((original.id, retained.id));
        let mut native_seen = BTreeSet::new();
        let mut current_seen = BTreeSet::new();
        while let Some((left, right)) = pair {
            check_cancellation(cancellation)?;
            if !native_seen.insert(left) || !current_seen.insert(right) {
                return Err(FirstSliceError::Identity);
            }
            let original = native.entity(left, true, cancellation)?;
            let current = self.entity(right, false, cancellation)?;
            if !same_declaration(original, current) {
                return Ok(None);
            }
            pair = match (original.container, current.container) {
                (Some(ContainerRef::Entity(left)), Some(ContainerRef::Entity(right))) => {
                    Some((left, right))
                }
                (Some(ContainerRef::File(left)), Some(ContainerRef::File(right)))
                    if left == right =>
                {
                    None
                }
                (Some(ContainerRef::Repository(left)), Some(ContainerRef::Repository(right)))
                    if left == right =>
                {
                    None
                }
                (None, None) => None,
                _ => return Ok(None),
            };
        }
        Ok(Some(retained.id))
    }
}

pub(super) fn same_declaration(left: &EntityRecord, right: &EntityRecord) -> bool {
    left.kind == right.kind
        && left.language == right.language
        && left.canonical_name == right.canonical_name
        && left.qualified_name == right.qualified_name
        && left.flags.contains(&EntityFlag::Synthetic)
            == right.flags.contains(&EntityFlag::Synthetic)
        && left
            .evidence
            .source
            .as_ref()
            .zip(right.evidence.source.as_ref())
            .is_some_and(|(left, right)| same_source(left, right))
}

fn insert<'a, K: Ord, T>(map: &mut BTreeMap<K, Option<&'a T>>, key: K, value: &'a T) {
    map.entry(key)
        .and_modify(|entry| *entry = None)
        .or_insert(Some(value));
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

fn contains(full: &SourceRef, part: &SourceRef) -> bool {
    full.repository() == part.repository()
        && full.generation() == part.generation()
        && full.content_hash() == part.content_hash()
        && full.span().file() == part.span().file()
        && full.span().start_byte() <= part.span().start_byte()
        && part.span().end_byte() <= full.span().end_byte()
}
