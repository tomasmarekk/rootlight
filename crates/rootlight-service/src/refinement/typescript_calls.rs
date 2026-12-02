//! Maps complete native call proofs onto current physical declarations.
//! Caller-owned dependencies require their original native ownership witness;
//! occurrence-owned calls keep that shape across project identity changes.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, FileId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityFlag, EntityKind, EntityRecord, EvidenceKind,
    ExtensionEnvelope, FactDomain, FactRef, FileRecord, IrLimits, NormalizedIrDocument,
    OccurrenceRecord, OccurrenceRole, OccurrenceTarget, ProducerKind, ProvenanceRecord,
    RelationEndpoint, RelationPredicate, RelationRecord, SYMBOL_IDENTITY_CLAIM_NAMESPACE,
    SourceRef, SourceSpan, decode_symbol_identity_claim_envelope, derive_occurrence_record_id,
    derive_provenance_record_id, derive_relation_record_id,
};

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
};

const CALL: &str = "typescript.direct_module_call.call";
const SITE: &str = "typescript.direct_module_call_site.call";
const CONSTRUCTOR: &str = "typescript.direct_module_constructor.call";
const FUNCTION_CONSTRUCTOR: &str = "typescript.direct_module_function_constructor.call";
const BLOCK_CONSTRUCTOR: &str = "typescript.direct_block_constructor.call";
const BLOCK_FUNCTION_CONSTRUCTOR: &str = "typescript.direct_block_function_constructor.call";
const UNPROVED_CONSTRUCTOR: &str = "typescript.unproved_constructor.call";
const BOUND_JS_CONSTRUCTOR: &str = "javascript.bound_function_constructor.call";
const UNPROVED_JS_CONSTRUCTOR: &str = "javascript.unproved_constructor.call";
const JS_FUNCTION_KEYWORD: &str = "javascript.bound_function_keyword.definition";

struct Frame<'a> {
    document: &'a NormalizedIrDocument,
    files: BTreeMap<FileId, Option<&'a FileRecord>>,
    entities: BTreeMap<SymbolId, Option<&'a EntityRecord>>,
    modules: BTreeMap<FileId, Option<&'a EntityRecord>>,
    contexts: BTreeMap<(EntityKind, String, SourceSpan), Option<&'a EntityRecord>>,
    producers: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    claims: BTreeMap<SymbolId, Option<&'a ExtensionEnvelope>>,
    definitions: BTreeMap<SymbolId, Option<&'a OccurrenceRecord>>,
    names: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    javascript_references: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    sites: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    edges: BTreeMap<SourceSpan, Vec<&'a RelationRecord>>,
    gaps: BTreeSet<SourceSpan>,
}

impl<'a> Frame<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self {
            document,
            files: BTreeMap::new(),
            entities: BTreeMap::new(),
            modules: BTreeMap::new(),
            contexts: BTreeMap::new(),
            producers: BTreeMap::new(),
            claims: BTreeMap::new(),
            definitions: BTreeMap::new(),
            names: BTreeMap::new(),
            javascript_references: BTreeMap::new(),
            sites: BTreeMap::new(),
            edges: BTreeMap::new(),
            gaps: BTreeSet::new(),
        };
        for file in &document.files {
            check_cancellation(cancellation)?;
            insert(&mut frame.files, file.id, file);
        }
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            insert(&mut frame.entities, entity.id, entity);
            if let Some(source) = &entity.evidence.source {
                insert(
                    &mut frame.contexts,
                    (entity.kind, entity.canonical_name.clone(), source.span()),
                    entity,
                );
            }
            if entity.kind == EntityKind::Module
                && entity.language == "typescript"
                && let Some(ContainerRef::File(file)) = entity.container
            {
                insert(&mut frame.modules, file, entity);
            }
        }
        for producer in &document.provenance {
            check_cancellation(cancellation)?;
            insert(&mut frame.producers, producer.id, producer);
        }
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice()
            {
                insert(&mut frame.claims, *symbol, envelope);
            }
        }
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if site.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = site.target
            {
                insert(&mut frame.definitions, symbol, site);
                insert(&mut frame.names, site.source.span(), site);
            } else if site.role == OccurrenceRole::CallSite {
                insert(&mut frame.sites, site.source.span(), site);
            } else if site.role == OccurrenceRole::Reference
                && site.syntax_kind == "javascript.identifier.reference"
            {
                insert(&mut frame.javascript_references, site.source.span(), site);
            }
        }
        for edge in &document.relations {
            check_cancellation(cancellation)?;
            if matches!(
                edge.predicate,
                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
            ) && let Some(source) = &edge.evidence.source
            {
                frame.edges.entry(source.span()).or_default().push(edge);
            }
        }
        for gap in &document.skipped_regions {
            check_cancellation(cancellation)?;
            if gap.domain == FactDomain::Relations
                && matches!(
                    gap.detail.as_str(),
                    "typescript-direct-module-call-binding-unavailable"
                        | "typescript-direct-module-constructor-binding-unavailable"
                )
            {
                frame.gaps.insert(gap.source.span());
            }
        }
        Ok(frame)
    }

    fn entity(&self, symbol: SymbolId, native: bool) -> Result<&'a EntityRecord, FirstSliceError> {
        let entity = required(&self.entities, &symbol)?;
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let file = required(&self.files, &full.span().file())?;
        let producer = self.producer(entity.provenance, file, native)?;
        let envelope = required(&self.claims, &symbol)?;
        let claim = decode_symbol_identity_claim_envelope(envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        if entity.repository != self.document.repository
            || entity.generation != self.document.generation
            || entity.language != file.language
            || entity.tier != producer.tier
            || !contains(
                file.evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?,
                full,
            )
            || envelope.repository != entity.repository
            || envelope.generation != entity.generation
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

    fn producer(
        &self,
        id: FactId,
        file: &FileRecord,
        native: bool,
    ) -> Result<&'a ProvenanceRecord, FirstSliceError> {
        let producer = required(&self.producers, &id)?;
        let full = file
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        if file.repository != self.document.repository
            || file.generation != self.document.generation
            || !matches!(file.language.as_str(), "typescript" | "javascript")
            || full.repository() != file.repository
            || full.generation() != file.generation
            || full.span().file() != file.id
            || full.span().start_byte() != 0
            || full.span().end_byte() != file.byte_length
            || full.content_hash() != file.content_hash
            || producer.repository != file.repository
            || producer.generation != file.generation
            || producer.language != file.language
            || !(producer.producer_kind == ProducerKind::Parser
                && producer.tier == AnalysisTier::TierD
                || !native
                    && producer.producer_kind == ProducerKind::Derivation
                    && producer.tier == AnalysisTier::TierB
                    && producer.rule.as_deref() == Some("rootlight.project-structural.v1"))
            || derive_provenance_record_id(producer).ok() != Some(producer.id)
            || !producer
                .input_sources
                .iter()
                .any(|source| same_source(source, full))
            || !producer
                .evidence_sources
                .iter()
                .any(|source| same_source(source, full))
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(producer)
    }

    fn definition(&self, entity: &EntityRecord) -> Result<&'a OccurrenceRecord, FirstSliceError> {
        let site = required(&self.definitions, &entity.id)?;
        let full = entity
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let syntax = match (
            entity.language.as_str(),
            entity.kind,
            entity.canonical_name.as_str(),
        ) {
            ("javascript", EntityKind::Function, "<anonymous>") => JS_FUNCTION_KEYWORD,
            ("javascript", EntityKind::Variable, _) => "javascript.identifier.definition",
            ("typescript", EntityKind::Class, _) => "typescript.type_identifier.definition",
            ("typescript", _, _) => "typescript.identifier.definition",
            _ => return Err(FirstSliceError::Identity),
        };
        if site.repository != entity.repository
            || site.generation != entity.generation
            || site.file != full.span().file()
            || site.provenance != entity.provenance
            || site.syntax_kind != syntax
            || !contains(full, &site.source)
            || site
                .evidence
                .source
                .as_ref()
                .is_none_or(|source| !contains(full, source) || !contains(source, &site.source))
            || derive_occurrence_record_id(site).ok() != Some(site.id)
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(site)
    }

    fn map(
        &self,
        native: &Frame<'_>,
        symbol: SymbolId,
    ) -> Result<&'a EntityRecord, FirstSliceError> {
        let original = native.entity(symbol, true)?;
        let full = original
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let current = if original.kind == EntityKind::Module {
            required(&self.modules, &full.span().file())?
        } else {
            let definition = native.definition(original)?;
            let current_definition = required(&self.names, &definition.source.span())?;
            let OccurrenceTarget::Resolved { symbol } = current_definition.target else {
                return Err(FirstSliceError::Identity);
            };
            let current = self.entity(symbol, false)?;
            // Native Definitions hash written identifiers; project Definitions
            // may hash decoded names. Physical NAME source and canonical claims
            // establish this join independently of those spelling recipes.
            if self.definition(current)? != current_definition
                || !same_source(&current_definition.source, &definition.source)
            {
                return Err(FirstSliceError::Identity);
            }
            current
        };
        let current = self.entity(current.id, false)?;
        if current.kind != original.kind
            || current.language != original.language
            || current.canonical_name != original.canonical_name
            || current.flags.contains(&EntityFlag::Synthetic)
                != original.flags.contains(&EntityFlag::Synthetic)
            || current
                .evidence
                .source
                .as_ref()
                .is_none_or(|source| !same_source(source, full))
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(current)
    }

    fn bound_javascript_construction(
        &self,
        native: &Frame<'_>,
        binding: &Binding<'_>,
    ) -> Result<(&'a EntityRecord, Option<SymbolId>), FirstSliceError> {
        let target = self.map(native, binding.target)?;
        let original = native.entity(binding.target, true)?;
        let (Some(ContainerRef::Entity(native_variable)), Some(ContainerRef::Entity(variable))) =
            (original.container, target.container)
        else {
            return Err(FirstSliceError::Identity);
        };
        let owner = self.map(native, native_variable)?;
        let site = binding.site;
        let reference = required(&self.javascript_references, &site.source.span())?;
        let file = required(&self.files, &site.file)?;
        self.producer(reference.provenance, file, false)?;
        if owner.id != variable
            || owner.kind != EntityKind::Variable
            || reference.target != (OccurrenceTarget::Resolved { symbol: variable })
            || reference.syntactic_text_hash != site.syntactic_text_hash
            || !same_source(&reference.source, &site.source)
            || derive_occurrence_record_id(reference).ok() != Some(reference.id)
        {
            return Err(FirstSliceError::Identity);
        }
        let context = match (site.enclosing, reference.enclosing) {
            (Some(native_context), Some(context)) => {
                let left = native.entity(native_context, true)?;
                let right = self.entity(context, false)?;
                if left.kind != right.kind
                    || left.canonical_name != right.canonical_name
                    || left
                        .evidence
                        .source
                        .as_ref()
                        .zip(right.evidence.source.as_ref())
                        .is_none_or(|(a, b)| !same_source(a, b) || !contains(a, &site.source))
                {
                    return Err(FirstSliceError::Identity);
                }
                Some(context)
            }
            (None, None) => None,
            _ => return Err(FirstSliceError::Identity),
        };
        Ok((target, context))
    }

    fn context(
        &self,
        native: &Frame<'_>,
        symbol: SymbolId,
        cancellation: &Cancellation,
    ) -> Result<&'a EntityRecord, FirstSliceError> {
        let original = native.entity(symbol, true)?;
        let source = original
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let retained = required(
            &self.contexts,
            &(
                original.kind,
                original.canonical_name.clone(),
                source.span(),
            ),
        )?;
        let mut pair = Some((original, retained));
        let mut seen = BTreeSet::new();
        while let Some((original, current)) = pair {
            check_cancellation(cancellation)?;
            if !seen.insert(original.id) {
                return Err(FirstSliceError::Identity);
            }
            let original = native.entity(original.id, true)?;
            let current = self.entity(current.id, false)?;
            if original.kind != current.kind
                || original.canonical_name != current.canonical_name
                || original
                    .evidence
                    .source
                    .as_ref()
                    .zip(current.evidence.source.as_ref())
                    .is_none_or(|(left, right)| !same_source(left, right))
            {
                return Err(FirstSliceError::Identity);
            }
            pair = match (original.container, current.container) {
                (Some(ContainerRef::Entity(left)), Some(ContainerRef::Entity(right))) => {
                    Some((native.entity(left, true)?, self.entity(right, false)?))
                }
                (Some(ContainerRef::File(left)), Some(ContainerRef::File(right)))
                    if left == right =>
                {
                    None
                }
                _ => return Err(FirstSliceError::Identity),
            };
        }
        Ok(retained)
    }

    fn nearest_callable(
        &self,
        context: SymbolId,
        cancellation: &Cancellation,
    ) -> Result<Option<&'a EntityRecord>, FirstSliceError> {
        let mut next = Some(context);
        let mut seen = BTreeSet::new();
        while let Some(symbol) = next {
            check_cancellation(cancellation)?;
            if !seen.insert(symbol) {
                return Err(FirstSliceError::Identity);
            }
            let entity = self.entity(symbol, false)?;
            if matches!(
                entity.kind,
                EntityKind::Function
                    | EntityKind::Method
                    | EntityKind::Constructor
                    | EntityKind::Closure
            ) {
                return Ok(Some(entity));
            }
            next = match entity.container {
                Some(ContainerRef::Entity(parent)) => Some(parent),
                _ => None,
            };
        }
        Ok(None)
    }
}

struct Binding<'a> {
    site: &'a OccurrenceRecord,
    edge: &'a RelationRecord,
    target: SymbolId,
    caller: Option<SymbolId>,
    producer: &'a ProvenanceRecord,
}

fn binding<'a>(
    frame: &Frame<'a>,
    site: &'a OccurrenceRecord,
) -> Result<Binding<'a>, FirstSliceError> {
    let OccurrenceTarget::Resolved { symbol: target } = site.target else {
        return Err(FirstSliceError::Identity);
    };
    let callee = frame.entity(target, true)?;
    frame.definition(callee)?;
    let file = required(&frame.files, &site.file)?;
    let producer = frame.producer(site.provenance, file, true)?;
    let bound_javascript = site.syntax_kind == BOUND_JS_CONSTRUCTOR;
    if file.language
        != if bound_javascript {
            "javascript"
        } else {
            "typescript"
        }
    {
        return Err(FirstSliceError::Identity);
    }
    let edges = frame
        .edges
        .get(&site.source.span())
        .ok_or(FirstSliceError::Identity)?;
    let [edge] = edges.as_slice() else {
        return Err(FirstSliceError::Identity);
    };
    let caller = match edge.subject {
        RelationEndpoint::Entity(owner) => {
            let owner_entity = frame.entity(owner, true)?;
            frame.definition(owner_entity)?;
            if site.syntax_kind != CALL
                || site.enclosing != Some(owner)
                || owner_entity.kind != EntityKind::Function
                || owner_entity.provenance != producer.id
                || owner_entity
                    .evidence
                    .source
                    .as_ref()
                    .is_none_or(|full| !contains(full, &site.source))
            {
                return Err(FirstSliceError::Identity);
            }
            Some(owner)
        }
        RelationEndpoint::Occurrence(id) if id == site.id => None,
        _ => return Err(FirstSliceError::Identity),
    };
    if let Some(context) = site.enclosing {
        let context = frame.entity(context, true)?;
        if context
            .evidence
            .source
            .as_ref()
            .is_none_or(|full| !contains(full, &site.source))
        {
            return Err(FirstSliceError::Identity);
        }
    }
    let mut parents = vec![FactRef::Fact(site.id), FactRef::Entity(target)];
    if let Some(caller) = caller {
        parents.push(FactRef::Entity(caller));
    }
    parents.sort_unstable();
    parents.dedup();
    let module = if bound_javascript {
        let Some(ContainerRef::Entity(variable)) = callee.container else {
            return Err(FirstSliceError::Identity);
        };
        let owner = frame.entity(variable, true)?;
        let definition = frame.definition(owner)?;
        let extent = callee
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        if callee.canonical_name != "<anonymous>"
            || owner.kind != EntityKind::Variable
            || owner.provenance != producer.id
            || definition.syntactic_text_hash != site.syntactic_text_hash
            || extent.span().file() != site.file
            || extent.content_hash() != site.source.content_hash()
            || extent.span().end_byte() > site.source.span().start_byte()
        {
            return Err(FirstSliceError::Identity);
        }
        None
    } else if matches!(
        site.syntax_kind.as_str(),
        BLOCK_CONSTRUCTOR | BLOCK_FUNCTION_CONSTRUCTOR
    ) {
        let Some(source) = &callee.evidence.source else {
            return Err(FirstSliceError::Identity);
        };
        if source.span().file() != site.file
            || source.content_hash() != site.source.content_hash()
            || source.span().end_byte() > site.source.span().start_byte()
        {
            return Err(FirstSliceError::Identity);
        }
        Some(required(&frame.modules, &site.file)?)
    } else {
        match callee.container {
            Some(ContainerRef::Entity(module)) => Some(frame.entity(module, true)?),
            _ => return Err(FirstSliceError::Identity),
        }
    };
    let module = module.map(|item| frame.entity(item.id, true)).transpose()?;
    let expected_kind = match site.syntax_kind.as_str() {
        CONSTRUCTOR | BLOCK_CONSTRUCTOR => EntityKind::Class,
        CALL | SITE | FUNCTION_CONSTRUCTOR | BLOCK_FUNCTION_CONSTRUCTOR | BOUND_JS_CONSTRUCTOR => {
            EntityKind::Function
        }
        _ => return Err(FirstSliceError::Identity),
    };
    if callee.kind != expected_kind
        || callee.flags.contains(&EntityFlag::Synthetic)
        || callee.provenance != producer.id
        || module.is_some_and(|module| {
            module.kind != EntityKind::Module
                || module.container != Some(ContainerRef::File(site.file))
        })
        || site.repository != frame.document.repository
        || site.generation != frame.document.generation
        || site.role != OccurrenceRole::CallSite
        || site.file != site.source.span().file()
        || site.source.content_hash() != file.content_hash
        || site.confidence.get() != 900
        || site.evidence.source.as_ref() != Some(&site.source)
        || !site.evidence.derivation.is_empty()
        || derive_occurrence_record_id(site).ok() != Some(site.id)
        || edge.repository != site.repository
        || edge.generation != site.generation
        || edge.predicate != RelationPredicate::Calls
        || edge.object != RelationEndpoint::Entity(target)
        || edge.confidence != site.confidence
        || edge.provenance != producer.id
        || edge.evidence_kind != EvidenceKind::Derived
        || edge.evidence.source.as_ref() != Some(&site.source)
        || edge.evidence.derivation != parents
        || derive_relation_record_id(edge).ok() != Some(edge.id)
        || frame.gaps.contains(&site.source.span())
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(Binding {
        site,
        edge,
        target,
        caller,
        producer,
    })
}

/// Retains complete native Calls bundles through current declaration identities.
///
/// # Errors
/// Rejects invalid or conflicting proof, cancellation, and quota failures before mutation.
pub(super) fn retain(
    project: &mut NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactRef>, FirstSliceError> {
    let mut active = Vec::new();
    let mut input_count = 0;
    for document in structural {
        check_cancellation(cancellation)?;
        input_count = checked_resource_length(
            input_count,
            super::normalized_record_count(document)?,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if matches!(
                site.syntax_kind.as_str(),
                CALL | SITE
                    | CONSTRUCTOR
                    | FUNCTION_CONSTRUCTOR
                    | BLOCK_CONSTRUCTOR
                    | BLOCK_FUNCTION_CONSTRUCTOR
                    | BOUND_JS_CONSTRUCTOR
            ) && matches!(site.target, OccurrenceTarget::Resolved { .. })
            {
                active.push(document);
                break;
            }
        }
    }
    if active.is_empty() {
        return Ok(BTreeSet::new());
    }
    let current = Frame::new(project, cancellation)?;
    let mut sites = Vec::new();
    let mut edges = Vec::new();
    let mut producers = BTreeMap::new();
    let mut consumed = BTreeSet::new();
    let mut removed = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for document in active {
        if document.repository != project.repository || document.generation != project.generation {
            return Err(FirstSliceError::Identity);
        }
        let native = Frame::new(document, cancellation)?;
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if !matches!(
                site.syntax_kind.as_str(),
                CALL | SITE
                    | CONSTRUCTOR
                    | FUNCTION_CONSTRUCTOR
                    | BLOCK_CONSTRUCTOR
                    | BLOCK_FUNCTION_CONSTRUCTOR
                    | BOUND_JS_CONSTRUCTOR
            ) || !matches!(site.target, OccurrenceTarget::Resolved { .. })
            {
                continue;
            }
            let bound_javascript = site.syntax_kind == BOUND_JS_CONSTRUCTOR;
            let binding = match binding(&native, site) {
                Err(FirstSliceError::Identity) if bound_javascript => continue,
                value => value?,
            };
            let (target, bound_context) = if bound_javascript {
                match current.bound_javascript_construction(&native, &binding) {
                    Err(FirstSliceError::Identity) => continue,
                    value => value?,
                }
            } else {
                (current.map(&native, binding.target)?, None)
            };
            if !seen.insert(site.source.span()) {
                return Err(FirstSliceError::Identity);
            }
            let constructor = matches!(
                site.syntax_kind.as_str(),
                CONSTRUCTOR
                    | FUNCTION_CONSTRUCTOR
                    | BLOCK_CONSTRUCTOR
                    | BLOCK_FUNCTION_CONSTRUCTOR
                    | BOUND_JS_CONSTRUCTOR
            );
            if matches!(
                site.syntax_kind.as_str(),
                BLOCK_CONSTRUCTOR | BLOCK_FUNCTION_CONSTRUCTOR
            ) {
                if current.context(&native, binding.target, cancellation)? != target {
                    return Err(FirstSliceError::Identity);
                }
            } else if constructor && !bound_javascript {
                let source_module = required(&native.modules, &site.file)?;
                let project_module = current.map(&native, source_module.id)?;
                if target.container != Some(ContainerRef::Entity(project_module.id)) {
                    return Err(FirstSliceError::Identity);
                }
            }
            let caller = binding
                .caller
                .map(|symbol| current.map(&native, symbol).map(|entity| entity.id))
                .transpose()?;
            let context = if bound_javascript {
                bound_context
            } else {
                site.enclosing
                    .map(|symbol| {
                        current
                            .context(&native, symbol, cancellation)
                            .map(|entity| entity.id)
                    })
                    .transpose()?
            };
            let file = required(&current.files, &site.file)?;
            if file.content_hash != site.source.content_hash() {
                return Err(FirstSliceError::Identity);
            }
            let mut retained = site.clone();
            retained.target = OccurrenceTarget::Resolved { symbol: target.id };
            retained.enclosing = context;
            retained.id =
                derive_occurrence_record_id(&retained).map_err(|_| FirstSliceError::Identity)?;
            let existing = match current.sites.get(&site.source.span()) {
                Some(Some(site)) => Some(*site),
                Some(None) => return Err(FirstSliceError::Identity),
                None => None,
            };
            let mut preserve = false;
            if let Some(existing) = existing {
                current.producer(existing.provenance, file, false)?;
                let compatible = if constructor {
                    let unresolved = existing.target
                        == (OccurrenceTarget::Unresolved {
                            text_hash: existing.syntactic_text_hash,
                        });
                    match existing.syntax_kind.as_str() {
                        syntax if syntax == site.syntax_kind => {
                            unresolved
                                || matches!(existing.target, OccurrenceTarget::Resolved { .. })
                        }
                        UNPROVED_CONSTRUCTOR if !bound_javascript => unresolved,
                        UNPROVED_JS_CONSTRUCTOR if bound_javascript => unresolved,
                        _ => false,
                    }
                } else {
                    matches!(existing.syntax_kind.as_str(), CALL | SITE)
                };
                if !same_source(&existing.source, &site.source)
                    || existing.syntactic_text_hash != site.syntactic_text_hash
                    || !compatible
                    || existing.evidence.source.as_ref() != Some(&existing.source)
                    || !existing.evidence.derivation.is_empty()
                    || derive_occurrence_record_id(existing).ok() != Some(existing.id)
                {
                    return Err(FirstSliceError::Identity);
                }
                if bound_javascript {
                    if existing.enclosing != context {
                        return Err(FirstSliceError::Identity);
                    }
                } else if let Some(owner) = existing.enclosing {
                    let owner = current.entity(owner, false)?;
                    let full = owner
                        .evidence
                        .source
                        .as_ref()
                        .ok_or(FirstSliceError::Identity)?;
                    if !contains(full, &site.source)
                        || site
                            .enclosing
                            .map(|owner| native.entity(owner, true))
                            .transpose()?
                            .and_then(|entity| entity.evidence.source.as_ref())
                            .is_none_or(|native_full| {
                                !(contains(native_full, full) || contains(full, native_full))
                            })
                    {
                        return Err(FirstSliceError::Identity);
                    }
                } else if context.is_some() {
                    return Err(FirstSliceError::Identity);
                }
                match existing.target {
                    OccurrenceTarget::Resolved { symbol } if symbol == target.id => {
                        retained = existing.clone();
                        preserve = true;
                    }
                    OccurrenceTarget::Resolved { .. } => return Err(FirstSliceError::Identity),
                    _ => {
                        removed.insert(FactRef::Fact(existing.id));
                    }
                }
                if !preserve {
                    retained.enclosing = existing.enclosing;
                    retained.id = derive_occurrence_record_id(&retained)
                        .map_err(|_| FirstSliceError::Identity)?;
                }
            }
            let mut has_edge = false;
            if let Some(existing_edges) = current.edges.get(&site.source.span()) {
                for edge in existing_edges {
                    check_cancellation(cancellation)?;
                    let producer = current.producer(edge.provenance, file, false)?;
                    let existing = existing.ok_or(FirstSliceError::Identity)?;
                    let mut parents = vec![FactRef::Fact(existing.id), FactRef::Entity(target.id)];
                    if matches!(edge.subject, RelationEndpoint::Entity(_))
                        && let Some(caller) = caller
                    {
                        parents.push(FactRef::Entity(caller));
                    }
                    parents.sort_unstable();
                    parents.dedup();
                    if edge.repository != project.repository
                        || edge.generation != project.generation
                        || edge
                            .evidence
                            .source
                            .as_ref()
                            .is_none_or(|source| !same_source(source, &site.source))
                        || edge.evidence_kind != EvidenceKind::Derived
                        || derive_relation_record_id(edge).ok() != Some(edge.id)
                        || edge.provenance != existing.provenance
                        || edge.confidence != existing.confidence
                        || !(producer.producer_kind == ProducerKind::Derivation
                            && edge.evidence.derivation.is_empty()
                            || producer.producer_kind == ProducerKind::Parser
                                && edge.evidence.derivation == parents)
                    {
                        return Err(FirstSliceError::Identity);
                    }
                    if edge.predicate == RelationPredicate::Calls {
                        // Supplemental project edges can already own the nearest callable.
                        // A native site-only proof must preserve that separate authority.
                        let project_callable_owner = if preserve
                            && !constructor
                            && producer.producer_kind == ProducerKind::Derivation
                            && producer.tier == AnalysisTier::TierB
                            && existing.confidence.get() == 800
                            && let Some(owner) = existing.enclosing
                            && edge.subject == RelationEndpoint::Entity(owner)
                            && let Some(context) = context
                        {
                            let callable = current.entity(owner, false)?;
                            let source_callback = site.syntax_kind == SITE
                                && callable.kind == EntityKind::Closure
                                && callable.canonical_name == "<anonymous>"
                                && callable.flags.contains(&EntityFlag::Synthetic)
                                && callable.container
                                    == Some(ContainerRef::Entity(
                                        required(&current.modules, &site.file)?.id,
                                    ));
                            callable.provenance == existing.provenance
                                && (source_callback
                                    || current
                                        .nearest_callable(context, cancellation)?
                                        .is_some_and(|callable| callable.id == owner))
                        } else {
                            false
                        };
                        if edge.object != RelationEndpoint::Entity(target.id)
                            || !(edge.subject == RelationEndpoint::Occurrence(retained.id)
                                || caller.is_some_and(|caller| {
                                    edge.subject == RelationEndpoint::Entity(caller)
                                })
                                || project_callable_owner)
                        {
                            return Err(FirstSliceError::Identity);
                        }
                        has_edge = true;
                    } else if !preserve && edge.subject == RelationEndpoint::Occurrence(existing.id)
                    {
                        removed.insert(FactRef::Fact(edge.id));
                    } else {
                        return Err(FirstSliceError::Identity);
                    }
                }
            }
            if !preserve {
                sites.push(retained.clone());
            }
            if !has_edge {
                let mut edge = binding.edge.clone();
                edge.subject = caller.map_or(
                    RelationEndpoint::Occurrence(retained.id),
                    RelationEndpoint::Entity,
                );
                edge.object = RelationEndpoint::Entity(target.id);
                edge.confidence = retained.confidence;
                edge.evidence.derivation =
                    vec![FactRef::Fact(retained.id), FactRef::Entity(target.id)];
                if let Some(caller) = caller {
                    edge.evidence.derivation.push(FactRef::Entity(caller));
                }
                edge.evidence.derivation.sort_unstable();
                edge.evidence.derivation.dedup();
                edge.id =
                    derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
                edges.push(edge);
            }
            if !preserve || !has_edge {
                match current.producers.get(&binding.producer.id) {
                    Some(Some(existing)) if *existing == binding.producer => {}
                    Some(_) => return Err(FirstSliceError::Identity),
                    None => {
                        producers.insert(binding.producer.id, binding.producer);
                    }
                }
            }
            consumed.extend([
                FactRef::Fact(binding.site.id),
                FactRef::Fact(binding.edge.id),
            ]);
        }
    }
    for record in super::records(project) {
        check_cancellation(cancellation)?;
        if !removed.contains(&record.key()) {
            let mut dangling = false;
            record.dependencies(|dependency| dangling |= removed.contains(&dependency));
            if dangling {
                return Err(FirstSliceError::Identity);
            }
        }
    }
    let removed_sites = project
        .occurrences
        .iter()
        .filter(|site| removed.contains(&FactRef::Fact(site.id)))
        .count();
    let removed_edges = project
        .relations
        .iter()
        .filter(|edge| removed.contains(&FactRef::Fact(edge.id)))
        .count();
    checked_resource_length(
        project
            .occurrences
            .len()
            .checked_sub(removed_sites)
            .ok_or(FirstSliceError::Identity)?,
        sites.len(),
        limits.max_occurrences,
        FirstSliceResource::Occurrences,
    )?;
    checked_resource_length(
        project
            .relations
            .len()
            .checked_sub(removed_edges)
            .ok_or(FirstSliceError::Identity)?,
        edges.len(),
        limits.max_relations,
        FirstSliceResource::Relations,
    )?;
    checked_resource_length(
        project.provenance.len(),
        producers.len(),
        limits.max_provenance_records,
        FirstSliceResource::Provenance,
    )?;
    let additions = sites
        .len()
        .checked_add(edges.len())
        .and_then(|count| count.checked_add(producers.len()))
        .ok_or(FirstSliceError::Limits)?;
    checked_resource_length(
        super::normalized_record_count(project)?
            .checked_sub(removed.len())
            .ok_or(FirstSliceError::Identity)?,
        additions,
        limits.max_total_records,
        FirstSliceResource::Records,
    )?;
    let mut additions = NormalizedIrDocument::empty(project.repository, project.generation);
    additions.version = project.version;
    additions.occurrences = sites;
    additions.relations = edges;
    additions
        .provenance
        .extend(producers.into_values().cloned());
    let mut removals = NormalizedIrDocument::empty(project.repository, project.generation);
    removals.version = project.version;
    removals.occurrences.extend(
        project
            .occurrences
            .iter()
            .filter(|site| removed.contains(&FactRef::Fact(site.id)))
            .cloned(),
    );
    removals.relations.extend(
        project
            .relations
            .iter()
            .filter(|edge| removed.contains(&FactRef::Fact(edge.id)))
            .cloned(),
    );
    let added_usage = crate::measure_append_usage(&additions, limits, cancellation)?;
    crate::measure_append_usage(project, limits, cancellation)?
        .checked_sub(crate::measure_append_usage(
            &removals,
            limits,
            cancellation,
        )?)
        .and_then(|usage| usage.checked_add(added_usage, limits))
        .map_err(|error| crate::map_ir_usage_error(error, cancellation))?;
    project
        .occurrences
        .try_reserve_exact(additions.occurrences.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .relations
        .try_reserve_exact(additions.relations.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .provenance
        .try_reserve_exact(additions.provenance.len())
        .map_err(|_| FirstSliceError::Limits)?;
    check_cancellation(cancellation)?;
    project
        .occurrences
        .retain(|site| !removed.contains(&FactRef::Fact(site.id)));
    project
        .relations
        .retain(|edge| !removed.contains(&FactRef::Fact(edge.id)));
    project.occurrences.extend(additions.occurrences);
    project.relations.extend(additions.relations);
    project.provenance.extend(additions.provenance);
    Ok(consumed)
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
        && part.span().start_byte() < part.span().end_byte()
        && part.span().end_byte() <= full.span().end_byte()
}
