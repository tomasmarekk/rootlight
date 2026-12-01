//! Keeps certified native source-shape bundles during project reconciliation.
//! Computed members retain proved inputs or uncertainty; written spreads retain
//! operands without claiming copied Fields or effective runtime property names.

mod computed_keys;
mod object_key_expressions;
mod object_spreads;

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
};
use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityKind, EntityRecord, ExtensionEnvelope,
    FactDomain, FactRef, FileRecord, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate,
    RelationRecord, SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SkippedRegionReason, SourceRef,
    decode_symbol_identity_claim_envelope, derive_relation_record_id,
};

const SOURCE: &str = "typescript.source_type_shape.definition";
const PATTERN: &str = "typescript.pattern_type_shape.definition";
const FIELD: &str = "typescript.source_shape.property_identifier.definition";
const QUOTED: &str = "typescript.source_shape.string.definition";
const METHOD_NAMES: &[&str] = &[
    "typescript.property_identifier.definition",
    "typescript.identifier.definition",
];
const COMPUTED: &str = "typescript.computed_source_field.definition";
const OBJECT: &str = "typescript.source_object_shape.definition";
const SHORTHAND: &str = "typescript.source_object_shorthand_field.definition";
const OBJECT_COMPUTED: &str = "typescript.source_object_computed_field.definition";
const OBJECT_COMPUTED_LITERAL: &str = "typescript.source_object_computed_literal_field.definition";
const OBJECT_FIELDS: &[&str] = &[
    "typescript.source_object_field.property_identifier.definition",
    "typescript.source_object_field.string.definition",
    "typescript.source_object_field.number.definition",
    SHORTHAND,
    OBJECT_COMPUTED,
    OBJECT_COMPUTED_LITERAL,
];
const JAVASCRIPT_OBJECT: &str = "javascript.source_object_shape.definition";
const JAVASCRIPT_SHORTHAND: &str = "javascript.source_object_shorthand_field.definition";
const JAVASCRIPT_OBJECT_FIELDS: &[&str] = &[
    "javascript.source_object_field.property_identifier.definition",
    "javascript.source_object_field.string.definition",
    "javascript.source_object_field.number.definition",
    JAVASCRIPT_SHORTHAND,
];
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const OBJECT_GAPS: &[&str] = &[
    "typescript-object-source-unavailable",
    "typescript-object-member-structure-unavailable",
];

fn object_field_definition(label: &str) -> bool {
    OBJECT_FIELDS.contains(&label) || JAVASCRIPT_OBJECT_FIELDS.contains(&label)
}

fn object_gap_language(detail: &str) -> Option<&'static str> {
    if OBJECT_GAPS.contains(&detail) {
        Some("typescript")
    } else if matches!(
        detail,
        "javascript-object-source-unavailable" | "javascript-object-member-structure-unavailable"
    ) {
        Some("javascript")
    } else {
        None
    }
}

struct DocumentIndex<'a> {
    files: BTreeMap<rootlight_ids::FileId, Option<&'a FileRecord>>,
    provenance: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    definitions: BTreeMap<SymbolId, Option<&'a OccurrenceRecord>>,
    claims: BTreeMap<SymbolId, Option<&'a ExtensionEnvelope>>,
    contains: BTreeMap<SymbolId, Option<&'a RelationRecord>>,
    declares: BTreeMap<SymbolId, Option<&'a RelationRecord>>,
}

impl<'a> DocumentIndex<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut index = Self {
            files: BTreeMap::new(),
            provenance: BTreeMap::new(),
            definitions: BTreeMap::new(),
            claims: BTreeMap::new(),
            contains: BTreeMap::new(),
            declares: BTreeMap::new(),
        };
        for file in &document.files {
            check_cancellation(cancellation)?;
            index
                .files
                .entry(file.id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(file));
        }
        for provenance in &document.provenance {
            check_cancellation(cancellation)?;
            index
                .provenance
                .entry(provenance.id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(provenance));
        }
        for occurrence in &document.occurrences {
            check_cancellation(cancellation)?;
            if occurrence.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
            {
                index
                    .definitions
                    .entry(symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(occurrence));
            }
        }
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice()
            {
                index
                    .claims
                    .entry(*symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(envelope));
            }
        }
        for relation in &document.relations {
            check_cancellation(cancellation)?;
            let relations = match relation.predicate {
                RelationPredicate::Contains => &mut index.contains,
                RelationPredicate::Declares => &mut index.declares,
                _ => continue,
            };
            if let RelationEndpoint::Entity(symbol) = relation.object {
                relations
                    .entry(symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(relation));
            }
        }
        Ok(index)
    }
}

struct NamedOwner<'a> {
    entity: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
}

#[derive(Default)]
pub(super) struct NativeTypeShapes<'a> {
    declarations: BTreeSet<SymbolId>,
    callable_members: BTreeSet<SymbolId>,
    entities: BTreeMap<SymbolId, &'a EntityRecord>,
    definitions: BTreeMap<FactId, &'a OccurrenceRecord>,
    claims: BTreeMap<FactId, &'a ExtensionEnvelope>,
    provenance: BTreeMap<FactId, &'a ProvenanceRecord>,
    contains: BTreeMap<FactId, &'a RelationRecord>,
    declares: BTreeMap<FactId, &'a RelationRecord>,
    named_owners: BTreeMap<SymbolId, NamedOwner<'a>>,
    key_gaps: BTreeMap<FactId, &'a SkippedRegion>,
    object_gaps: BTreeMap<FactId, &'a SkippedRegion>,
    key_bindings: computed_keys::KeyBindings<'a>,
    object_key_expressions: object_key_expressions::ObjectKeyExpressions<'a>,
    object_spreads: object_spreads::ObjectSpreads<'a>,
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
            let runtime_keys = object_key_expressions::runtime_fields(document, cancellation)?;
            let mut roots = BTreeSet::new();
            let mut computed = BTreeSet::new();
            let mut object_computed = BTreeSet::new();
            let mut object_literals = BTreeSet::new();
            for entity in &document.entities {
                check_cancellation(cancellation)?;
                if entity.language == "typescript"
                    && entity.kind == EntityKind::Field
                    && entity.canonical_name == "<computed-property>"
                {
                    computed.insert(entity.id);
                }
                if entity.kind == EntityKind::Struct
                    && ((entity.language == "typescript"
                        && matches!(
                            entity.canonical_name.as_str(),
                            "<type-literal>" | "<type-pattern>" | "<object-literal>"
                        ))
                        || (entity.language == "javascript"
                            && entity.canonical_name == "<object-literal>"))
                {
                    roots.insert(entity.id);
                }
            }
            for definition in &document.occurrences {
                check_cancellation(cancellation)?;
                if matches!(
                    definition.syntax_kind.as_str(),
                    SOURCE | PATTERN | OBJECT | JAVASCRIPT_OBJECT
                ) {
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
                if matches!(
                    definition.syntax_kind.as_str(),
                    OBJECT_COMPUTED | OBJECT_COMPUTED_LITERAL
                ) {
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        return Err(FirstSliceError::Identity);
                    };
                    object_computed.insert(symbol);
                    if definition.syntax_kind == OBJECT_COMPUTED_LITERAL {
                        object_literals.insert(symbol);
                    }
                }
            }
            computed.retain(|symbol| !object_computed.contains(symbol));
            if roots.is_empty() {
                for site in &document.occurrences {
                    check_cancellation(cancellation)?;
                    if matches!(site.syntax_kind.as_str(), FIELD | QUOTED)
                        || object_field_definition(site.syntax_kind.as_str())
                    {
                        return Err(FirstSliceError::Identity);
                    }
                }
                if computed.is_empty()
                    && !document
                        .skipped_regions
                        .iter()
                        .any(|gap| object_gap_language(&gap.detail).is_some())
                    && !document.extensions.iter().any(|envelope| {
                        matches!(
                            envelope.namespace.as_str(),
                            rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                                | rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                        )
                    })
                {
                    continue;
                }
            }
            let entities = document
                .entities
                .iter()
                .map(|entity| (entity.id, entity))
                .collect::<BTreeMap<_, _>>();
            let source_index = DocumentIndex::new(document, cancellation)?;
            for gap in &document.skipped_regions {
                check_cancellation(cancellation)?;
                let Some(language) = object_gap_language(&gap.detail) else {
                    continue;
                };
                let file = source_index
                    .files
                    .get(&gap.source.span().file())
                    .copied()
                    .flatten()
                    .ok_or(FirstSliceError::Identity)?;
                let provenance = source_index
                    .provenance
                    .get(&gap.provenance)
                    .copied()
                    .flatten()
                    .ok_or(FirstSliceError::Identity)?;
                if gap.repository != document.repository
                    || gap.generation != document.generation
                    || gap.source.repository() != document.repository
                    || gap.source.generation() != document.generation
                    || gap.source.content_hash() != file.content_hash
                    || gap.source.span().start_byte() >= gap.source.span().end_byte()
                    || gap.source.span().end_byte() > file.byte_length
                    || file.language != language
                    || gap.domain != FactDomain::Entities
                    || gap.reason != SkippedRegionReason::UnsupportedConstruct
                    || gap.evidence.source.as_ref() != Some(&gap.source)
                    || provenance.repository != document.repository
                    || provenance.generation != document.generation
                    || provenance.producer_kind != ProducerKind::Parser
                    || provenance.language != language
                    || provenance.tier != AnalysisTier::TierD
                    || !provenance
                        .input_sources
                        .iter()
                        .any(|source| contains(source, &gap.source))
                {
                    return Err(FirstSliceError::Identity);
                }
                insert_exact(&mut result.object_gaps, gap.id, gap)?;
                insert_exact(&mut result.provenance, provenance.id, provenance)?;
            }
            for root in &roots {
                check_cancellation(cancellation)?;
                let entity = entities
                    .get(root)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let label = match (entity.language.as_str(), entity.canonical_name.as_str()) {
                    ("typescript", "<type-literal>") => SOURCE,
                    ("typescript", "<type-pattern>") => PATTERN,
                    ("typescript", "<object-literal>") => OBJECT,
                    ("javascript", "<object-literal>") => JAVASCRIPT_OBJECT,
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
                result.record_entity(
                    document,
                    entity,
                    &[label],
                    None,
                    &source_index,
                    cancellation,
                )?;
                result.record_contains(
                    document,
                    RelationEndpoint::File(file),
                    entity,
                    &source_index,
                    cancellation,
                )?;
            }
            let mut names = BTreeSet::new();
            let mut object_fields = BTreeSet::new();
            let mut object_sites = BTreeSet::new();
            let mut object_names = BTreeSet::new();
            let mut method_sites = BTreeSet::new();
            let mut methods = BTreeMap::new();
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
                let root = entities
                    .get(&owner)
                    .copied()
                    .ok_or(FirstSliceError::Identity)?;
                let object = root.canonical_name == "<object-literal>";
                let method = entity.kind == EntityKind::Method
                    && root.language == "typescript"
                    && root.canonical_name == "<type-literal>";
                let computed_object = object_computed.contains(&entity.id);
                let literal_success =
                    object_literals.contains(&entity.id) && entity.flags.is_empty();
                let flags_valid = if computed_object {
                    object && (literal_success || entity.flags == [EntityFlag::Synthetic])
                } else {
                    !entity.flags.contains(&EntityFlag::Synthetic)
                        && (!object || entity.flags.is_empty())
                };
                if (!method && entity.kind != EntityKind::Field)
                    || entity.language != root.language
                    || !flags_valid
                    || (!object
                        && !method
                        && !names.insert((owner, entity.canonical_name.as_str())))
                    || (object && !object_fields.insert(entity.id))
                {
                    return Err(FirstSliceError::Identity);
                }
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
                if computed_object
                    && ((!literal_success && entity.canonical_name != "<computed-property>")
                        || (literal_success
                            && (entity.canonical_name.is_empty()
                                || entity.canonical_name.chars().any(char::is_control)))
                        || entity
                            .display_name
                            .strip_prefix('[')
                            .and_then(|name| name.strip_suffix(']'))
                            .is_none_or(|name| name.trim().is_empty())
                        || result.key_bindings.contains(entity.id))
                {
                    return Err(FirstSliceError::Identity);
                }
                if object {
                    let definition = source_index
                        .definitions
                        .get(&entity.id)
                        .copied()
                        .flatten()
                        .ok_or(FirstSliceError::Identity)?;
                    if !object_names.insert((owner, definition.source.span())) {
                        return Err(FirstSliceError::Identity);
                    }
                }
                if !strictly_contains(outer, full)
                    || entity.provenance != root.provenance
                    || (object && !object_sites.insert((owner, full.span())))
                    || (method && !method_sites.insert(full.span()))
                {
                    return Err(FirstSliceError::Identity);
                }
                result.record_entity(
                    document,
                    entity,
                    if object && root.language == "javascript" {
                        JAVASCRIPT_OBJECT_FIELDS
                    } else if object {
                        OBJECT_FIELDS
                    } else if method {
                        METHOD_NAMES
                    } else {
                        &[FIELD, QUOTED]
                    },
                    Some(owner),
                    &source_index,
                    cancellation,
                )?;
                let containment = result.record_contains(
                    document,
                    RelationEndpoint::Entity(owner),
                    entity,
                    &source_index,
                    cancellation,
                )?;
                if computed_object {
                    let mut gaps = document
                        .skipped_regions
                        .iter()
                        .filter(|gap| gap.detail == KEY_GAP && gap.source == *full);
                    if literal_success || runtime_keys.contains(&entity.id) {
                        if gaps.next().is_some() {
                            return Err(FirstSliceError::Identity);
                        }
                    } else {
                        let gap = gaps.next().ok_or(FirstSliceError::Identity)?;
                        if gaps.next().is_some()
                            || gap.domain != FactDomain::Relations
                            || gap.repository != document.repository
                            || gap.generation != document.generation
                            || gap.provenance != entity.provenance
                            || gap.reason != SkippedRegionReason::UnsupportedConstruct
                            || gap.evidence.source.as_ref() != Some(full)
                        {
                            return Err(FirstSliceError::Identity);
                        }
                        insert_exact(&mut result.key_gaps, gap.id, gap)?;
                    }
                }
                result.declarations.insert(entity.id);
                if method {
                    result.record_declares(containment, &source_index)?;
                    methods.insert(entity.id, entity);
                    result.callable_members.insert(entity.id);
                }
            }
            result.record_method_parameters(document, &methods, &source_index, cancellation)?;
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
                result.record_entity(
                    document,
                    entity,
                    &[COMPUTED],
                    Some(owner),
                    &source_index,
                    cancellation,
                )?;
                result.record_contains(
                    document,
                    RelationEndpoint::Entity(owner),
                    entity,
                    &source_index,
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
                result.declarations.insert(entity.id);
            }
            for definition in &document.occurrences {
                check_cancellation(cancellation)?;
                if (matches!(definition.syntax_kind.as_str(), FIELD | QUOTED | COMPUTED)
                    || object_field_definition(definition.syntax_kind.as_str()))
                    && !result.definitions.contains_key(&definition.id)
                {
                    return Err(FirstSliceError::Identity);
                }
            }
            result.object_key_expressions.collect(
                document,
                &result.entities,
                &source_index,
                cancellation,
            )?;
            result.object_spreads.collect(
                document,
                &result.entities,
                &source_index,
                cancellation,
            )?;
        }
        Ok(result)
    }

    pub(super) fn declarations(&self) -> &BTreeSet<SymbolId> {
        &self.declarations
    }

    fn record_method_parameters(
        &mut self,
        document: &'a NormalizedIrDocument,
        methods: &BTreeMap<SymbolId, &'a EntityRecord>,
        index: &DocumentIndex<'a>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        if methods.is_empty() {
            return Ok(());
        }
        for parameter in &document.entities {
            check_cancellation(cancellation)?;
            let Some(ContainerRef::Entity(owner)) = parameter.container else {
                continue;
            };
            let Some(method) = methods.get(&owner) else {
                continue;
            };
            if !matches!(
                parameter.kind,
                EntityKind::Parameter | EntityKind::TypeParameter
            ) {
                continue;
            }
            let outer = method
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            let full = parameter
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            let definition = index
                .definitions
                .get(&parameter.id)
                .copied()
                .flatten()
                .ok_or(FirstSliceError::Identity)?;
            if !strictly_contains(outer, full)
                || parameter.provenance != method.provenance
                || !definition.syntax_kind.starts_with("typescript.")
            {
                return Err(FirstSliceError::Identity);
            }
            self.record_entity(
                document,
                parameter,
                &[&definition.syntax_kind],
                Some(owner),
                index,
                cancellation,
            )?;
            let containment = self.record_contains(
                document,
                RelationEndpoint::Entity(owner),
                parameter,
                index,
                cancellation,
            )?;
            self.record_declares(containment, index)?;
            self.declarations.insert(parameter.id);
            self.callable_members.insert(parameter.id);
        }
        Ok(())
    }

    fn opaque_entity(&self, symbol: &SymbolId) -> bool {
        // Signature children remain ordinary named declarations. The shape
        // and its Fields retain their stricter target and edge rules.
        self.entities.contains_key(symbol) && !self.callable_members.contains(symbol)
    }

    fn record_named_owner(
        &mut self,
        document: &'a NormalizedIrDocument,
        entity: &'a EntityRecord,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        if !matches!(
            entity.kind,
            EntityKind::TypeAlias | EntityKind::Interface | EntityKind::Function
        ) || entity.flags.contains(&EntityFlag::Synthetic)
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
            EntityKind::Interface => {
                definition.syntax_kind == "typescript.type_identifier.definition"
            }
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
        index: &DocumentIndex<'a>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let file = index
            .files
            .get(&full.span().file())
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        let language = if (labels.len() == 1 && labels.first().copied() == Some(JAVASCRIPT_OBJECT))
            || labels == JAVASCRIPT_OBJECT_FIELDS
        {
            "javascript"
        } else {
            "typescript"
        };
        if entity.language != language
            || (language == "javascript" && file.language != language)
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
        let definition = index
            .definitions
            .get(&entity.id)
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        let object_name_extent_valid = if matches!(
            definition.syntax_kind.as_str(),
            SHORTHAND | JAVASCRIPT_SHORTHAND
        ) {
            definition.source == *full
        } else {
            strictly_contains(full, &definition.source)
        };
        if !labels.contains(&definition.syntax_kind.as_str())
            || definition.enclosing != enclosing
            || definition.file != file.id
            || definition.repository != document.repository
            || definition.generation != document.generation
            || definition.provenance != entity.provenance
            || definition.evidence.source.as_ref() != Some(full)
            || !contains(full, &definition.source)
            || (entity.kind == EntityKind::Struct && definition.source != *full)
            || (labels == METHOD_NAMES && !strictly_contains(full, &definition.source))
            || (object_field_definition(definition.syntax_kind.as_str())
                && (definition.source.span().start_byte() != full.span().start_byte()
                    || !object_name_extent_valid
                    || definition.syntactic_text_hash
                        != rootlight_ids::content_hash(entity.display_name.as_bytes())))
        {
            return Err(FirstSliceError::Identity);
        }
        let envelope = index
            .claims
            .get(&entity.id)
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        let claim = decode_symbol_identity_claim_envelope(envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        if envelope.repository != document.repository
            || envelope.generation != document.generation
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
        let provenance = index
            .provenance
            .get(&entity.provenance)
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        if provenance.repository != document.repository
            || provenance.generation != document.generation
            || provenance.language != language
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
        index: &DocumentIndex<'a>,
        cancellation: &Cancellation,
    ) -> Result<&'a RelationRecord, FirstSliceError> {
        check_cancellation(cancellation)?;
        let edge = index
            .contains
            .get(&entity.id)
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        if edge.subject != parent
            || edge.provenance != entity.provenance
            || edge.evidence.source != entity.evidence.source
            || edge.repository != document.repository
            || edge.generation != document.generation
        {
            return Err(FirstSliceError::Identity);
        }
        insert_exact(&mut self.contains, edge.id, edge)?;
        Ok(edge)
    }

    fn record_declares(
        &mut self,
        containment: &RelationRecord,
        index: &DocumentIndex<'a>,
    ) -> Result<(), FirstSliceError> {
        let RelationEndpoint::Entity(symbol) = containment.object else {
            return Err(FirstSliceError::Identity);
        };
        let edge = index
            .declares
            .get(&symbol)
            .copied()
            .flatten()
            .ok_or(FirstSliceError::Identity)?;
        let mut expected = containment.clone();
        expected.predicate = RelationPredicate::Declares;
        expected.id =
            derive_relation_record_id(&expected).map_err(|_| FirstSliceError::Identity)?;
        if *edge != expected {
            return Err(FirstSliceError::Identity);
        }
        insert_exact(&mut self.declares, edge.id, edge)
    }

    pub(super) fn retain(
        &self,
        mut project: NormalizedIrDocument,
        limits: &rootlight_ir::IrLimits,
        cancellation: &Cancellation,
    ) -> Result<NormalizedIrDocument, FirstSliceError> {
        if self.entities.is_empty() && self.object_gaps.is_empty() {
            self.object_spreads
                .retain(&mut project, limits, cancellation)?;
            return Ok(project);
        }
        // Index the retained frame once; thousands of source-owned pairs must
        // not each rescan the aggregate project graph.
        let mut retained_entities = BTreeMap::new();
        let mut retained_sites = BTreeMap::new();
        for entity in &project.entities {
            check_cancellation(cancellation)?;
            if self.entities.contains_key(&entity.id) && self.entities[&entity.id] != entity {
                return Err(FirstSliceError::Identity);
            }
            retained_entities.insert(entity.id, entity);
            retained_sites
                .entry((entity.kind, entity.evidence.source.as_ref()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(entity.id));
        }
        for entity in self.entities.values() {
            check_cancellation(cancellation)?;
            if retained_entities.get(&entity.id).copied() != Some(*entity)
                || retained_sites
                    .get(&(entity.kind, entity.evidence.source.as_ref()))
                    .copied()
                    .flatten()
                    != Some(entity.id)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let mut found_definitions = BTreeSet::new();
        let mut found_claims = BTreeSet::new();
        for claim in &project.extensions {
            check_cancellation(cancellation)?;
            if let Some(expected) = self.claims.get(&claim.id)
                && (*expected != claim || !found_claims.insert(claim.id))
            {
                return Err(FirstSliceError::Identity);
            }
            if claim.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && claim.evidence.derivation.iter().any(|reference| {
                    matches!(reference, FactRef::Entity(symbol) if self.entities.contains_key(symbol))
                })
                && self.claims.get(&claim.id).copied() != Some(claim)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if found_claims.len() != self.claims.len() {
            return Err(FirstSliceError::Identity);
        }
        let mut found_provenance = BTreeSet::new();
        for provenance in &project.provenance {
            check_cancellation(cancellation)?;
            if let Some(expected) = self.provenance.get(&provenance.id)
                && (*expected != provenance || !found_provenance.insert(provenance.id))
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let mut missing_provenance = Vec::new();
        for (id, provenance) in &self.provenance {
            check_cancellation(cancellation)?;
            if !found_provenance.contains(id) {
                if !self.object_gaps.values().any(|gap| gap.provenance == *id) {
                    return Err(FirstSliceError::Identity);
                }
                missing_provenance
                    .try_reserve(1)
                    .map_err(|_| FirstSliceError::Limits)?;
                missing_provenance.push(*provenance);
            }
        }
        for site in &project.occurrences {
            check_cancellation(cancellation)?;
            if let Some(expected) = self.definitions.get(&site.id)
                && (*expected != site || !found_definitions.insert(site.id))
            {
                return Err(FirstSliceError::Identity);
            }
            let targets_shape = match &site.target {
                OccurrenceTarget::Resolved { symbol } => self.opaque_entity(symbol),
                OccurrenceTarget::Candidates { symbols, .. } => {
                    symbols.iter().any(|id| self.opaque_entity(id))
                }
                OccurrenceTarget::Unresolved { .. } => false,
            };
            if targets_shape && self.definitions.get(&site.id).copied() != Some(site) {
                return Err(FirstSliceError::Identity);
            }
        }
        if found_definitions.len() != self.definitions.len() {
            return Err(FirstSliceError::Identity);
        }
        let mut retained_edges = BTreeMap::new();
        let mut retained_edge_sites = BTreeSet::new();
        for edge in &project.relations {
            check_cancellation(cancellation)?;
            if retained_edges.insert(edge.id, edge).is_some() {
                return Err(FirstSliceError::Identity);
            }
            retained_edge_sites.insert((edge.subject, edge.predicate, edge.object));
            if [edge.subject, edge.object].iter().any(|endpoint| {
                matches!(endpoint, RelationEndpoint::Entity(symbol) if self.opaque_entity(symbol))
            }) && self
                .contains
                .get(&edge.id)
                .copied()
                .or_else(|| self.declares.get(&edge.id).copied())
                != Some(edge)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let mut missing = Vec::new();
        let source_edges = self
            .contains
            .len()
            .checked_add(self.declares.len())
            .ok_or(FirstSliceError::Limits)?;
        missing
            .try_reserve_exact(source_edges)
            .map_err(|_| FirstSliceError::Limits)?;
        for edge in self
            .contains
            .values()
            .chain(self.declares.values())
            .copied()
        {
            check_cancellation(cancellation)?;
            let existing = retained_edges.get(&edge.id).copied();
            if let Some(existing) = existing {
                if existing != edge {
                    return Err(FirstSliceError::Identity);
                }
            } else {
                if retained_edge_sites.contains(&(edge.subject, edge.predicate, edge.object)) {
                    return Err(FirstSliceError::Identity);
                }
                missing.push(edge);
            }
        }
        let mut retained_gaps = BTreeMap::new();
        let mut retained_gap_sites = BTreeSet::new();
        for gap in &project.skipped_regions {
            check_cancellation(cancellation)?;
            if retained_gaps.insert(gap.id, gap).is_some() {
                return Err(FirstSliceError::Identity);
            }
            retained_gap_sites.insert((gap.domain, gap.detail.as_str(), &gap.source));
        }
        let mut missing_gaps = Vec::new();
        missing_gaps
            .try_reserve_exact(
                self.key_gaps
                    .len()
                    .checked_add(self.object_gaps.len())
                    .ok_or(FirstSliceError::Limits)?,
            )
            .map_err(|_| FirstSliceError::Limits)?;
        for gap in self.key_gaps.values().chain(self.object_gaps.values()) {
            check_cancellation(cancellation)?;
            if let Some(existing) = retained_gaps.get(&gap.id).copied() {
                if existing != *gap {
                    return Err(FirstSliceError::Identity);
                }
            } else {
                if retained_gap_sites.contains(&(gap.domain, gap.detail.as_str(), &gap.source)) {
                    return Err(FirstSliceError::Identity);
                }
                missing_gaps.push(*gap);
            }
        }
        checked_resource_length(
            project.provenance.len(),
            missing_provenance.len(),
            limits.max_provenance_records,
            FirstSliceResource::Provenance,
        )?;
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
                .and_then(|count| count.checked_add(missing_provenance.len()))
                .ok_or(FirstSliceError::Limits)?,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        project
            .provenance
            .try_reserve_exact(missing_provenance.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project
            .provenance
            .extend(missing_provenance.into_iter().cloned());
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
        self.object_key_expressions
            .retain(&mut project, limits, cancellation)?;
        self.object_spreads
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
