//! Keeps certified native source-type bundles during project reconciliation.
//! Computed Fields preserve written structure and either a local binding proof or
//! an explicit key gap; their names do not assert a runtime-evaluated property key.

mod computed_keys;

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
};
use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityKind, EntityRecord, ExtensionEnvelope,
    FactDomain, FactRef, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole, OccurrenceTarget,
    ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate, RelationRecord,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SkippedRegionReason, SourceRef,
    decode_symbol_identity_claim_envelope,
};

const SOURCE: &str = "typescript.source_type_shape.definition";
const PATTERN: &str = "typescript.pattern_type_shape.definition";
const FIELD: &str = "typescript.source_shape.property_identifier.definition";
const QUOTED: &str = "typescript.source_shape.string.definition";
const COMPUTED: &str = "typescript.computed_source_field.definition";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";

struct NamedOwner<'a> {
    entity: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
}

#[derive(Default)]
pub(super) struct NativeTypeShapes<'a> {
    fields: BTreeSet<SymbolId>,
    entities: BTreeMap<SymbolId, &'a EntityRecord>,
    definitions: BTreeMap<FactId, &'a OccurrenceRecord>,
    claims: BTreeMap<FactId, &'a ExtensionEnvelope>,
    provenance: BTreeMap<FactId, &'a ProvenanceRecord>,
    contains: BTreeMap<FactId, &'a RelationRecord>,
    named_owners: BTreeMap<SymbolId, NamedOwner<'a>>,
    key_gaps: BTreeMap<FactId, &'a SkippedRegion>,
    key_bindings: computed_keys::KeyBindings<'a>,
}

impl<'a> NativeTypeShapes<'a> {
    pub(super) fn collect(
        documents: &'a [NormalizedIrDocument],
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut result = Self::default();
        let mut shape_sites = BTreeSet::new();
        for document in documents {
            check_cancellation(cancellation)?;
            result.key_bindings.collect(document, cancellation)?;
            let mut roots = BTreeSet::new();
            let mut computed = BTreeSet::new();
            for entity in &document.entities {
                check_cancellation(cancellation)?;
                if entity.language == "typescript"
                    && entity.kind == EntityKind::Field
                    && entity.canonical_name == "<computed-property>"
                {
                    computed.insert(entity.id);
                }
                if entity.language == "typescript"
                    && entity.kind == EntityKind::Struct
                    && matches!(
                        entity.canonical_name.as_str(),
                        "<type-literal>" | "<type-pattern>"
                    )
                {
                    roots.insert(entity.id);
                }
            }
            for definition in &document.occurrences {
                check_cancellation(cancellation)?;
                if matches!(definition.syntax_kind.as_str(), SOURCE | PATTERN) {
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        return Err(FirstSliceError::Identity);
                    };
                    roots.insert(symbol);
                }
                if definition.syntax_kind == COMPUTED {
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        return Err(FirstSliceError::Identity);
                    };
                    computed.insert(symbol);
                }
            }
            if roots.is_empty() {
                for site in &document.occurrences {
                    check_cancellation(cancellation)?;
                    if matches!(site.syntax_kind.as_str(), FIELD | QUOTED) {
                        return Err(FirstSliceError::Identity);
                    }
                }
                if computed.is_empty() {
                    continue;
                }
            }
            let entities = document
                .entities
                .iter()
                .map(|entity| (entity.id, entity))
                .collect::<BTreeMap<_, _>>();
            for root in &roots {
                check_cancellation(cancellation)?;
                let entity = entities
                    .get(root)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let label = match entity.canonical_name.as_str() {
                    "<type-literal>" => SOURCE,
                    "<type-pattern>" => PATTERN,
                    _ => return Err(FirstSliceError::Identity),
                };
                if entity.kind != EntityKind::Struct
                    || entity.flags != [EntityFlag::Synthetic]
                    || entity.display_name != entity.canonical_name
                {
                    return Err(FirstSliceError::Identity);
                }
                let Some(ContainerRef::File(file)) = entity.container else {
                    return Err(FirstSliceError::Identity);
                };
                let full = entity
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                if full.span().file() != file || !shape_sites.insert(full.span()) {
                    return Err(FirstSliceError::Identity);
                }
                result.record_entity(document, entity, &[label], None, cancellation)?;
                result.record_contains(
                    document,
                    RelationEndpoint::File(file),
                    entity,
                    cancellation,
                )?;
            }
            let mut names = BTreeSet::new();
            for entity in &document.entities {
                check_cancellation(cancellation)?;
                let Some(ContainerRef::Entity(owner)) = entity.container else {
                    continue;
                };
                if !roots.contains(&owner) {
                    continue;
                }
                if computed.contains(&entity.id) {
                    continue;
                }
                if entity.kind != EntityKind::Field
                    || entity.flags.contains(&EntityFlag::Synthetic)
                    || !names.insert((owner, entity.canonical_name.as_str()))
                {
                    return Err(FirstSliceError::Identity);
                }
                let root = entities
                    .get(&owner)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let outer = root
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                let full = entity
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                if !strictly_contains(outer, full) || entity.provenance != root.provenance {
                    return Err(FirstSliceError::Identity);
                }
                result.record_entity(
                    document,
                    entity,
                    &[FIELD, QUOTED],
                    Some(owner),
                    cancellation,
                )?;
                result.record_contains(
                    document,
                    RelationEndpoint::Entity(owner),
                    entity,
                    cancellation,
                )?;
                result.fields.insert(entity.id);
            }
            let mut computed_sites = BTreeSet::new();
            for symbol in computed {
                check_cancellation(cancellation)?;
                let entity = entities
                    .get(&symbol)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let Some(ContainerRef::Entity(owner)) = entity.container else {
                    return Err(FirstSliceError::Identity);
                };
                let owner_entity = entities
                    .get(&owner)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let full = entity
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                let outer = owner_entity
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?;
                entity
                    .display_name
                    .strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'))
                    .filter(|name| !name.trim().is_empty())
                    .ok_or(FirstSliceError::Identity)?;
                let definition = own_definition(document, entity)?;
                if entity.kind != EntityKind::Field
                    || entity.flags != [EntityFlag::Synthetic]
                    || entity.canonical_name != "<computed-property>"
                    || definition.syntactic_text_hash
                        != rootlight_ids::content_hash(entity.display_name.as_bytes())
                    || !strictly_contains(outer, full)
                    || entity.provenance != owner_entity.provenance
                    || !computed_sites.insert(full.span())
                {
                    return Err(FirstSliceError::Identity);
                }
                if roots.contains(&owner) {
                    if !matches!(
                        owner_entity.canonical_name.as_str(),
                        "<type-literal>" | "<type-pattern>"
                    ) {
                        return Err(FirstSliceError::Identity);
                    }
                } else {
                    result.record_named_owner(document, owner_entity, cancellation)?;
                }
                result.record_entity(document, entity, &[COMPUTED], Some(owner), cancellation)?;
                result.record_contains(
                    document,
                    RelationEndpoint::Entity(owner),
                    entity,
                    cancellation,
                )?;
                let mut gaps = document.skipped_regions.iter().filter(|gap| {
                    gap.domain == FactDomain::Relations
                        && gap.detail == KEY_GAP
                        && gap.source == *full
                });
                match (result.key_bindings.contains(entity.id), gaps.next()) {
                    (true, None) => {}
                    (false, Some(gap)) => {
                        if gap.repository != document.repository
                            || gap.generation != document.generation
                            || gap.provenance != entity.provenance
                            || gap.reason != SkippedRegionReason::UnsupportedConstruct
                            || gap.evidence.source.as_ref() != Some(full)
                        {
                            return Err(FirstSliceError::Identity);
                        }
                        insert_exact(&mut result.key_gaps, gap.id, gap)?;
                    }
                    _ => return Err(FirstSliceError::Identity),
                }
                if gaps.next().is_some() {
                    return Err(FirstSliceError::Identity);
                }
                result.fields.insert(entity.id);
            }
            for definition in &document.occurrences {
                check_cancellation(cancellation)?;
                if matches!(definition.syntax_kind.as_str(), FIELD | QUOTED | COMPUTED)
                    && !result.definitions.contains_key(&definition.id)
                {
                    return Err(FirstSliceError::Identity);
                }
            }
        }
        Ok(result)
    }

    pub(super) fn fields(&self) -> &BTreeSet<SymbolId> {
        &self.fields
    }

    fn record_named_owner(
        &mut self,
        document: &'a NormalizedIrDocument,
        entity: &'a EntityRecord,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        if !matches!(entity.kind, EntityKind::TypeAlias | EntityKind::Function)
            || entity.flags.contains(&EntityFlag::Synthetic)
            || entity.language != "typescript"
            || entity.repository != document.repository
            || entity.generation != document.generation
        {
            return Err(FirstSliceError::Identity);
        }
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let definition = own_definition(document, entity)?;
        let accepted_label = match entity.kind {
            EntityKind::TypeAlias => matches!(
                definition.syntax_kind.as_str(),
                "typescript.type_identifier.definition"
                    | "typescript.local_type_alias.type_identifier.definition"
            ),
            EntityKind::Function => definition.syntax_kind == "typescript.identifier.definition",
            _ => false,
        };
        if !accepted_label
            || !contains(full, &definition.source)
            || definition.evidence.source.as_ref() != Some(full)
            || definition.provenance != entity.provenance
        {
            return Err(FirstSliceError::Identity);
        }
        validate_claim(document, entity)?;
        self.named_owners
            .insert(entity.id, NamedOwner { entity, definition });
        Ok(())
    }

    pub(super) fn validate_project_owners(
        &self,
        project: &NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        for (symbol, native) in &self.named_owners {
            check_cancellation(cancellation)?;
            let mut owners = project
                .entities
                .iter()
                .filter(|entity| entity.id == *symbol);
            let owner = owners.next().ok_or(FirstSliceError::Identity)?;
            let definition = own_definition(project, owner)?;
            let native_full = native
                .entity
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if owners.next().is_some()
                || owner.kind != native.entity.kind
                || owner.language != native.entity.language
                || owner.canonical_name != native.entity.canonical_name
                || owner.container != native.entity.container
                || owner.flags.contains(&EntityFlag::Synthetic)
                || owner.repository != native.entity.repository
                || owner.generation != native.entity.generation
                || !same_source(&definition.source, &native.definition.source)
                || owner.evidence.source.as_ref().is_none_or(|source| {
                    !contains(native_full, source) || !contains(source, &definition.source)
                })
            {
                return Err(FirstSliceError::Identity);
            }
            validate_claim(project, owner)?;
        }
        self.key_bindings.validate_project(project, cancellation)
    }

    fn record_entity(
        &mut self,
        document: &'a NormalizedIrDocument,
        entity: &'a EntityRecord,
        labels: &[&str],
        enclosing: Option<SymbolId>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let file = document
            .files
            .iter()
            .find(|file| file.id == full.span().file())
            .ok_or(FirstSliceError::Identity)?;
        if entity.language != "typescript"
            || entity.tier != AnalysisTier::TierD
            || entity.repository != document.repository
            || entity.generation != document.generation
            || full.repository() != document.repository
            || full.generation() != document.generation
            || full.content_hash() != file.content_hash
            || full.span().start_byte() >= full.span().end_byte()
            || full.span().end_byte() > file.byte_length
        {
            return Err(FirstSliceError::Identity);
        }
        let mut definitions = document.occurrences.iter().filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
        });
        let definition = definitions.next().ok_or(FirstSliceError::Identity)?;
        if definitions.next().is_some()
            || !labels.contains(&definition.syntax_kind.as_str())
            || definition.enclosing != enclosing
            || definition.file != file.id
            || definition.repository != document.repository
            || definition.generation != document.generation
            || definition.provenance != entity.provenance
            || definition.evidence.source.as_ref() != Some(full)
            || !contains(full, &definition.source)
            || (entity.kind == EntityKind::Struct && definition.source != *full)
        {
            return Err(FirstSliceError::Identity);
        }
        let mut claims = document.extensions.iter().filter(|extension| {
            extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && extension.evidence.derivation == [FactRef::Entity(entity.id)]
        });
        let envelope = claims.next().ok_or(FirstSliceError::Identity)?;
        let claim = decode_symbol_identity_claim_envelope(envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        if claims.next().is_some()
            || envelope.provenance != entity.provenance
            || envelope.evidence.source.as_ref() != Some(full)
            || claim.symbol != entity.id
            || claim.repository != entity.repository
            || claim.language != entity.language
            || claim.kind != entity.kind
            || claim.container != entity.container
            || claim.declared_identity != entity.canonical_name
            || claim.derived_symbol() != entity.id
        {
            return Err(FirstSliceError::Identity);
        }
        let provenance = document
            .provenance
            .iter()
            .find(|record| record.id == entity.provenance)
            .ok_or(FirstSliceError::Identity)?;
        if provenance.repository != document.repository
            || provenance.generation != document.generation
            || provenance.language != "typescript"
            || provenance.tier != AnalysisTier::TierD
            || provenance.producer_kind != ProducerKind::Parser
            || !provenance
                .input_sources
                .iter()
                .any(|source| contains(source, full))
        {
            return Err(FirstSliceError::Identity);
        }
        insert_exact(&mut self.entities, entity.id, entity)?;
        insert_exact(&mut self.definitions, definition.id, definition)?;
        insert_exact(&mut self.claims, envelope.id, envelope)?;
        insert_exact(&mut self.provenance, provenance.id, provenance)?;
        Ok(())
    }

    fn record_contains(
        &mut self,
        document: &'a NormalizedIrDocument,
        parent: RelationEndpoint,
        entity: &'a EntityRecord,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        let mut edges = document.relations.iter().filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(entity.id)
        });
        let edge = edges.next().ok_or(FirstSliceError::Identity)?;
        if edges.next().is_some()
            || edge.subject != parent
            || edge.provenance != entity.provenance
            || edge.evidence.source != entity.evidence.source
            || edge.repository != document.repository
            || edge.generation != document.generation
        {
            return Err(FirstSliceError::Identity);
        }
        insert_exact(&mut self.contains, edge.id, edge)
    }

    pub(super) fn retain(
        &self,
        mut project: NormalizedIrDocument,
        limits: &rootlight_ir::IrLimits,
        cancellation: &Cancellation,
    ) -> Result<NormalizedIrDocument, FirstSliceError> {
        if self.entities.is_empty() {
            return Ok(project);
        }
        for entity in project
            .entities
            .iter()
            .filter(|entity| self.entities.contains_key(&entity.id))
        {
            check_cancellation(cancellation)?;
            if self.entities[&entity.id] != entity {
                return Err(FirstSliceError::Identity);
            }
        }
        for entity in self.entities.values() {
            check_cancellation(cancellation)?;
            if !project.entities.iter().any(|retained| retained == *entity) {
                return Err(FirstSliceError::Identity);
            }
            if project.entities.iter().any(|other| {
                other.id != entity.id
                    && other.kind == entity.kind
                    && other.evidence.source == entity.evidence.source
            }) {
                return Err(FirstSliceError::Identity);
            }
        }
        for definition in self.definitions.values() {
            check_cancellation(cancellation)?;
            if !project
                .occurrences
                .iter()
                .any(|retained| retained == *definition)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        for claim in self.claims.values() {
            check_cancellation(cancellation)?;
            if !project.extensions.iter().any(|retained| retained == *claim) {
                return Err(FirstSliceError::Identity);
            }
        }
        for claim in &project.extensions {
            check_cancellation(cancellation)?;
            if claim.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && claim.evidence.derivation.iter().any(|reference| {
                    matches!(reference, FactRef::Entity(symbol) if self.entities.contains_key(symbol))
                })
                && self.claims.get(&claim.id).copied() != Some(claim)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        for provenance in self.provenance.values() {
            check_cancellation(cancellation)?;
            if !project
                .provenance
                .iter()
                .any(|retained| retained == *provenance)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        for site in &project.occurrences {
            check_cancellation(cancellation)?;
            let targets_shape = match &site.target {
                OccurrenceTarget::Resolved { symbol } => self.entities.contains_key(symbol),
                OccurrenceTarget::Candidates { symbols, .. } => {
                    symbols.iter().any(|id| self.entities.contains_key(id))
                }
                OccurrenceTarget::Unresolved { .. } => false,
            };
            if targets_shape && self.definitions.get(&site.id).copied() != Some(site) {
                return Err(FirstSliceError::Identity);
            }
        }
        for edge in &project.relations {
            check_cancellation(cancellation)?;
            if [edge.subject, edge.object].iter().any(|endpoint| {
                matches!(endpoint, RelationEndpoint::Entity(symbol) if self.entities.contains_key(symbol))
            }) && self.contains.get(&edge.id).copied() != Some(edge)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let mut missing = Vec::new();
        missing
            .try_reserve_exact(self.contains.len())
            .map_err(|_| FirstSliceError::Limits)?;
        for edge in self.contains.values() {
            check_cancellation(cancellation)?;
            let existing = project
                .relations
                .iter()
                .find(|retained| retained.id == edge.id);
            if let Some(existing) = existing {
                if existing != *edge {
                    return Err(FirstSliceError::Identity);
                }
            } else {
                if project.relations.iter().any(|other| {
                    other.subject == edge.subject
                        && other.predicate == edge.predicate
                        && other.object == edge.object
                }) {
                    return Err(FirstSliceError::Identity);
                }
                missing.push(*edge);
            }
        }
        let mut missing_gaps = Vec::new();
        missing_gaps
            .try_reserve_exact(self.key_gaps.len())
            .map_err(|_| FirstSliceError::Limits)?;
        for gap in self.key_gaps.values() {
            check_cancellation(cancellation)?;
            if let Some(existing) = project
                .skipped_regions
                .iter()
                .find(|existing| existing.id == gap.id)
            {
                if existing != *gap {
                    return Err(FirstSliceError::Identity);
                }
            } else {
                if project.skipped_regions.iter().any(|existing| {
                    existing.detail == KEY_GAP && same_source(&existing.source, &gap.source)
                }) {
                    return Err(FirstSliceError::Identity);
                }
                missing_gaps.push(*gap);
            }
        }
        checked_resource_length(
            project.relations.len(),
            missing.len(),
            limits.max_relations,
            FirstSliceResource::Relations,
        )?;
        checked_resource_length(
            super::normalized_record_count(&project)?,
            missing
                .len()
                .checked_add(missing_gaps.len())
                .ok_or(FirstSliceError::Limits)?,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        project
            .relations
            .try_reserve_exact(missing.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project.relations.extend(missing.into_iter().cloned());
        checked_resource_length(
            project.skipped_regions.len(),
            missing_gaps.len(),
            limits.max_skipped_regions,
            FirstSliceResource::SkippedRegions,
        )?;
        project
            .skipped_regions
            .try_reserve_exact(missing_gaps.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project
            .skipped_regions
            .extend(missing_gaps.into_iter().cloned());
        self.key_bindings
            .retain(&mut project, limits, cancellation)?;
        Ok(project)
    }
}

fn own_definition<'a>(
    document: &'a NormalizedIrDocument,
    entity: &EntityRecord,
) -> Result<&'a OccurrenceRecord, FirstSliceError> {
    let mut definitions = document.occurrences.iter().filter(|site| {
        site.role == OccurrenceRole::Definition
            && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
    });
    let definition = definitions.next().ok_or(FirstSliceError::Identity)?;
    if definitions.next().is_some()
        || definition.repository != document.repository
        || definition.generation != document.generation
        || definition.file != definition.source.span().file()
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(definition)
}

fn validate_claim(
    document: &NormalizedIrDocument,
    entity: &EntityRecord,
) -> Result<(), FirstSliceError> {
    let mut claims = document.extensions.iter().filter(|extension| {
        extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
            && extension.evidence.derivation == [FactRef::Entity(entity.id)]
    });
    let envelope = claims.next().ok_or(FirstSliceError::Identity)?;
    let claim =
        decode_symbol_identity_claim_envelope(envelope).map_err(|_| FirstSliceError::Identity)?;
    if claims.next().is_some()
        || envelope.repository != document.repository
        || envelope.generation != document.generation
        || envelope.provenance != entity.provenance
        || envelope.evidence.source != entity.evidence.source
        || claim.symbol != entity.id
        || claim.repository != entity.repository
        || claim.language != entity.language
        || claim.kind != entity.kind
        || claim.container != entity.container
        || claim.declared_identity != entity.canonical_name
        || claim.derived_symbol() != entity.id
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(())
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span() == right.span()
}

fn insert_exact<'a, K: Ord, V: PartialEq>(
    records: &mut BTreeMap<K, &'a V>,
    key: K,
    value: &'a V,
) -> Result<(), FirstSliceError> {
    if records
        .insert(key, value)
        .is_some_and(|previous| previous != value)
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(())
}

fn contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().start_byte() < inner.span().end_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}

fn strictly_contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    contains(outer, inner) && outer.span() != inner.span()
}
