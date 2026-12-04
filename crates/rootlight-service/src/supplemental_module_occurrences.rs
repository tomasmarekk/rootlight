//! Carries exact SDK module names and imported TypeScript uses across partitions.
//! Ordinary supplemental relations are recovered first. Replacements use a
//! separate complete-target closure and commit without changing declarations.

use super::{
    Cancellation, FirstSliceError, SerializedSizeCounter, check_cancellation, map_ir_usage_error,
    measure_append_usage, merged_document_version, supplemental_relation_endpoint_resolves,
};
use rootlight_ids::{FactId, FileId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, CoverageStatus, EntityKind, EntityRecord, EvidenceKind, FactDomain,
    FactRef, FileRecord, IrLimits, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate,
    RelationRecord, SkippedRegion, SourceRef, SourceSpan, derive_occurrence_record_id,
    derive_provenance_record_id, derive_relation_record_id, derive_skipped_region_id,
};
use std::collections::{BTreeMap, BTreeSet};

/// Actual supplemental records retained while ordinary recovery consumes its input.
pub(super) struct Captured {
    document: NormalizedIrDocument,
    scope: RecoveryScope,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryScope {
    Ordinary,
    UnresolvedTypeScriptModuleFields,
}

fn unresolved_typescript_module_field_group(sites: &[&OccurrenceRecord]) -> bool {
    if sites
        .iter()
        .any(|site| !matches!(site.target, OccurrenceTarget::Unresolved { .. }))
    {
        return false;
    }
    match sites {
        [site] => {
            site.role == OccurrenceRole::Reference
                && site.syntax_kind == "typescript.export_name.reference"
        }
        [first, second] => {
            first.role != second.role
                && sites
                    .iter()
                    .all(|site| site.syntax_kind == "typescript.import_name.reference")
        }
        _ => false,
    }
}

fn python_import_alias(site: &OccurrenceRecord) -> bool {
    site.role == OccurrenceRole::ImportUse
        && site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_BINDING
}

fn module_field(site: &OccurrenceRecord) -> bool {
    if python_import_alias(site) {
        return true;
    }
    matches!(
        site.role,
        OccurrenceRole::Reference | OccurrenceRole::ImportUse
    ) && matches!(
        site.syntax_kind.as_str(),
        "typescript.import_name.reference"
            | "typescript.export_name.reference"
            | "typescript.export_local.reference"
            | "javascript.import_name.reference"
            | "javascript.export_name.reference"
            | "javascript.export_local.reference"
    )
}

fn typescript_body_binding(site: &OccurrenceRecord) -> bool {
    matches!(
        (site.role, site.syntax_kind.as_str()),
        (
            OccurrenceRole::TypeUse,
            "typescript.type_identifier.reference"
        ) | (OccurrenceRole::Reference, "typescript.identifier.reference")
    )
}

fn typescript_call_site(site: &OccurrenceRecord) -> bool {
    site.role == OccurrenceRole::CallSite && site.syntax_kind == "typescript.call.call"
}

fn python_module_member_call(site: &OccurrenceRecord) -> bool {
    site.role == OccurrenceRole::CallSite
        && site.syntax_kind == rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL
}

fn recoverable_call_site(site: &OccurrenceRecord) -> bool {
    typescript_call_site(site) || python_module_member_call(site)
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum SiteGroup {
    Binding,
    Call,
}

fn site_group(site: &OccurrenceRecord) -> Option<SiteGroup> {
    if site.role == OccurrenceRole::CallSite {
        Some(SiteGroup::Call)
    } else if module_field(site) || typescript_body_binding(site) {
        Some(SiteGroup::Binding)
    } else {
        None
    }
}

fn targets(site: &OccurrenceRecord) -> Option<Vec<SymbolId>> {
    match &site.target {
        OccurrenceTarget::Resolved { symbol } => Some(vec![*symbol]),
        OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } if *completeness == CoverageStatus::Complete
            && !symbols.is_empty()
            && u64::try_from(symbols.len()).ok() == Some(*total_count)
            && symbols.windows(2).all(|pair| pair[0] < pair[1]) =>
        {
            Some(symbols.clone())
        }
        _ => None,
    }
}

/// Keeps only the input needed after ordinary relation extraction consumes its document.
///
/// # Errors
/// Returns cancellation or allocation refusal without changing the input.
pub(super) fn capture(
    document: &NormalizedIrDocument,
    scope: RecoveryScope,
    cancellation: &Cancellation,
) -> Result<Option<Captured>, FirstSliceError> {
    let mut fields = BTreeSet::new();
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        if module_field(site) && targets(site).is_some()
            || ((typescript_body_binding(site) || recoverable_call_site(site))
                && matches!(site.target, OccurrenceTarget::Resolved { .. }))
        {
            let group = if recoverable_call_site(site) {
                SiteGroup::Call
            } else {
                SiteGroup::Binding
            };
            fields.insert((site.source.span(), group));
        }
    }
    if fields.is_empty() {
        return Ok(None);
    }
    let mut retained = NormalizedIrDocument::empty(document.repository, document.generation);
    retained.version = document.version;
    retained
        .occurrences
        .try_reserve_exact(fields.len().saturating_mul(2))
        .map_err(|_| FirstSliceError::Limits)?;
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        if let Some(group) = site_group(site)
            && fields.contains(&(site.source.span(), group))
        {
            retained.occurrences.push(site.clone());
        }
    }
    let predicates = retained
        .occurrences
        .iter()
        .map(|site| {
            let predicate = if site.role == OccurrenceRole::CallSite {
                RelationPredicate::Calls
            } else {
                RelationPredicate::RefersTo
            };
            (site.id, predicate)
        })
        .collect::<BTreeMap<_, _>>();
    for relation in &document.relations {
        check_cancellation(cancellation)?;
        if let RelationEndpoint::Occurrence(id) = relation.subject
            && predicates.get(&id) == Some(&relation.predicate)
        {
            retained
                .relations
                .try_reserve(1)
                .map_err(|_| FirstSliceError::Limits)?;
            retained.relations.push(relation.clone());
        }
    }
    let mut by_id = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        insert(&mut by_id, entity.id, entity);
    }
    let mut required = BTreeSet::new();
    let mut pending = Vec::new();
    for site in &retained.occurrences {
        check_cancellation(cancellation)?;
        for id in site
            .enclosing
            .into_iter()
            .chain(targets(site).into_iter().flatten())
        {
            if required.insert(id) {
                pending.push(id);
            }
        }
    }
    while let Some(id) = pending.pop() {
        check_cancellation(cancellation)?;
        if let Some(entity) = unique(&by_id, &id)
            && let Some(ContainerRef::Entity(parent)) = entity.container
            && required.insert(parent)
        {
            pending.push(parent);
        }
    }
    // Keep actual provider/container records, rather than cloning unrelated
    // declarations or substituting the consumer's one-file authority for them.
    retained
        .files
        .try_reserve_exact(document.files.len())
        .map_err(|_| FirstSliceError::Limits)?;
    retained
        .entities
        .try_reserve_exact(required.len())
        .map_err(|_| FirstSliceError::Limits)?;
    retained
        .provenance
        .try_reserve_exact(document.provenance.len())
        .map_err(|_| FirstSliceError::Limits)?;
    retained.files.extend(document.files.iter().cloned());
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if required.contains(&entity.id) {
            retained.entities.push(entity.clone());
        }
    }
    retained
        .provenance
        .extend(document.provenance.iter().cloned());
    Ok(Some(Captured {
        document: retained,
        scope,
    }))
}

fn insert<'a, K: Ord, T>(map: &mut BTreeMap<K, Option<&'a T>>, key: K, value: &'a T) {
    map.entry(key)
        .and_modify(|entry| *entry = None)
        .or_insert(Some(value));
}

fn unique<'a, K: Ord, T>(map: &BTreeMap<K, Option<&'a T>>, key: &K) -> Option<&'a T> {
    map.get(key).copied().flatten()
}

struct Frame<'a> {
    document: &'a NormalizedIrDocument,
    files: BTreeMap<FileId, Option<&'a FileRecord>>,
    entities: BTreeMap<SymbolId, Option<&'a EntityRecord>>,
    provenance: BTreeMap<FactId, Option<&'a ProvenanceRecord>>,
    sites: BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>,
    groups: BTreeMap<(SourceSpan, SiteGroup), Vec<&'a OccurrenceRecord>>,
    relations: BTreeMap<FactId, Option<&'a RelationRecord>>,
    edges: BTreeMap<FactId, Vec<&'a RelationRecord>>,
    owner_calls: BTreeMap<(SourceSpan, SymbolId), Option<&'a RelationRecord>>,
    gaps: BTreeMap<SourceSpan, Vec<&'a SkippedRegion>>,
}

impl<'a> Frame<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        call_spans: &BTreeSet<SourceSpan>,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let mut frame = Self {
            document,
            files: BTreeMap::new(),
            entities: BTreeMap::new(),
            provenance: BTreeMap::new(),
            sites: BTreeMap::new(),
            groups: BTreeMap::new(),
            relations: BTreeMap::new(),
            edges: BTreeMap::new(),
            owner_calls: BTreeMap::new(),
            gaps: BTreeMap::new(),
        };
        for file in &document.files {
            check_cancellation(cancellation)?;
            insert(&mut frame.files, file.id, file);
        }
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            insert(&mut frame.entities, entity.id, entity);
        }
        for producer in &document.provenance {
            check_cancellation(cancellation)?;
            insert(&mut frame.provenance, producer.id, producer);
        }
        let mut named_ids = BTreeSet::new();
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            let Some(group) = site_group(site) else {
                continue;
            };
            let span = site.source.span();
            if group == SiteGroup::Call && !call_spans.contains(&span) {
                continue;
            }
            insert(&mut frame.sites, (span, site.role), site);
            frame.groups.entry((span, group)).or_default().push(site);
            named_ids.insert(site.id);
        }
        for relation in &document.relations {
            check_cancellation(cancellation)?;
            insert(&mut frame.relations, relation.id, relation);
            if let RelationEndpoint::Occurrence(id) = relation.subject
                && named_ids.contains(&id)
            {
                frame.edges.entry(id).or_default().push(relation);
            }
            if let (RelationPredicate::Calls, RelationEndpoint::Entity(owner), Some(source)) = (
                relation.predicate,
                relation.subject,
                relation.evidence.source.as_ref(),
            ) && call_spans.contains(&source.span())
            {
                insert(&mut frame.owner_calls, (source.span(), owner), relation);
            }
        }
        for gap in &document.skipped_regions {
            check_cancellation(cancellation)?;
            frame.gaps.entry(gap.source.span()).or_default().push(gap);
        }
        Ok(frame)
    }
}

struct Custody<'a> {
    primary: Frame<'a>,
    supplemental: Frame<'a>,
}

impl Custody<'_> {
    fn imported_binding_target(&self, site: &OccurrenceRecord) -> bool {
        let OccurrenceTarget::Resolved { symbol } = &site.target else {
            return false;
        };
        let Some(entity) = unique(&self.primary.entities, symbol) else {
            return false;
        };
        let Some(producer) = unique(&self.primary.provenance, &site.provenance) else {
            return false;
        };
        let kind_matches = match site.role {
            OccurrenceRole::TypeUse => matches!(
                entity.kind,
                EntityKind::Class
                    | EntityKind::Enum
                    | EntityKind::Interface
                    | EntityKind::TypeAlias
            ),
            OccurrenceRole::CallSite if python_module_member_call(site) => {
                matches!(entity.kind, EntityKind::Function | EntityKind::Class)
                    && matches!(entity.container, Some(ContainerRef::Entity(module))
                        if unique(&self.primary.entities, &module).is_some_and(|module| module.kind == EntityKind::Module))
            }
            OccurrenceRole::Reference | OccurrenceRole::CallSite => {
                entity.kind == EntityKind::Function
            }
            _ => false,
        };
        kind_matches
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() != site.file)
            && producer.producer.name() == "rootlight-project-semantics"
            && producer.tier == AnalysisTier::TierB
    }

    fn retained_owner_call(&self, site: &OccurrenceRecord, relation: &RelationRecord) -> bool {
        let Some(owner) = site.enclosing else {
            return false;
        };
        if !unique(&self.primary.entities, &owner).is_some_and(|entity| {
            matches!(
                entity.kind,
                EntityKind::Function
                    | EntityKind::Method
                    | EntityKind::Constructor
                    | EntityKind::Closure
            )
        }) {
            return false;
        }
        let Some(retained) = unique(&self.primary.owner_calls, &(site.source.span(), owner)) else {
            return false;
        };
        // Ordinary recovery keeps the callable owner as the graph endpoint.
        let mut expected = relation.clone();
        expected.subject = RelationEndpoint::Entity(owner);
        let Ok(id) = derive_relation_record_id(&expected) else {
            return false;
        };
        expected.id = id;
        retained == &expected && unique(&self.primary.relations, &id) == Some(retained)
    }

    // For module and variable owners ordinary recovery attaches the call to
    // the unresolved primary site. Its exact edge must move with the site ID.
    fn retained_site_call(
        &self,
        old: &OccurrenceRecord,
        new: &OccurrenceRecord,
        relation: &RelationRecord,
    ) -> Option<&RelationRecord> {
        let owner = unique(&self.primary.entities, &old.enclosing?)?;
        if matches!(
            owner.kind,
            EntityKind::Function
                | EntityKind::Method
                | EntityKind::Constructor
                | EntityKind::Closure
        ) {
            return None;
        }
        let [edge] = self.primary.edges.get(&old.id)?.as_slice() else {
            return None;
        };
        let reference = unique(
            &self.supplemental.sites,
            &(new.source.span(), OccurrenceRole::Reference),
        )?;
        let [reference_edge] = self.supplemental.edges.get(&reference.id)?.as_slice() else {
            return None;
        };
        if reference.syntax_kind != "typescript.identifier.reference"
            || reference.provenance != new.provenance
            || reference.source != new.source
            || reference.target != new.target
            || reference.syntactic_text_hash != new.syntactic_text_hash
            || reference.evidence.source.as_ref() != Some(&new.source)
            || !reference.evidence.derivation.is_empty()
            || derive_occurrence_record_id(reference).ok() != Some(reference.id)
            || reference_edge.predicate != RelationPredicate::RefersTo
            || reference_edge.object != relation.object
            || reference_edge.provenance != reference.provenance
            || reference_edge.confidence != reference.confidence
            || reference_edge.evidence_kind != EvidenceKind::Derived
            || reference_edge.evidence != reference.evidence
            || derive_relation_record_id(reference_edge).ok() != Some(reference_edge.id)
        {
            return None;
        }
        let mut expected = relation.clone();
        expected.subject = RelationEndpoint::Occurrence(old.id);
        expected.id = derive_relation_record_id(&expected).ok()?;
        (**edge == expected && unique(&self.primary.relations, &edge.id) == Some(*edge))
            .then_some(*edge)
    }

    fn retired_python_call_edge(
        &self,
        old: &OccurrenceRecord,
        relation: &RelationRecord,
    ) -> Result<Option<&RelationRecord>, ()> {
        let owner = old.enclosing.ok_or(())?;
        if self
            .primary
            .owner_calls
            .contains_key(&(old.source.span(), owner))
            && !self.retained_owner_call(old, relation)
        {
            return Err(());
        }
        let Some(edges) = self.primary.edges.get(&old.id) else {
            return Ok(None);
        };
        let [edge] = edges.as_slice() else {
            return Err(());
        };
        let mut expected = relation.clone();
        expected.subject = RelationEndpoint::Occurrence(old.id);
        expected.id = derive_relation_record_id(&expected).map_err(|_| ())?;
        (**edge == expected && unique(&self.primary.relations, &edge.id) == Some(*edge))
            .then_some(Some(*edge))
            .ok_or(())
    }

    fn source(&self, source: &SourceRef) -> bool {
        let Some(file) = unique(&self.primary.files, &source.span().file()) else {
            return false;
        };
        source.repository() == self.primary.document.repository
            && source.generation() == self.primary.document.generation
            && file.repository == self.primary.document.repository
            && file.generation == self.primary.document.generation
            && source.content_hash() == file.content_hash
            && source.span().end_byte() <= file.byte_length
            && unique(&self.supplemental.files, &file.id) == Some(file)
    }

    fn producer(&self, id: FactId, language: &str) -> bool {
        let Some(record) = unique(&self.primary.provenance, &id) else {
            return false;
        };
        unique(&self.supplemental.provenance, &id) == Some(record)
            && record.repository == self.primary.document.repository
            && record.generation == self.primary.document.generation
            && record.producer_kind == ProducerKind::Derivation
            && record.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
            && record.rule.as_deref() == Some("rootlight.project-structural.v1")
            && record.language == language
            && record.derivation_parents.is_empty()
            && !record.input_sources.is_empty()
            && !record.evidence_sources.is_empty()
            && record
                .input_sources
                .iter()
                .chain(&record.evidence_sources)
                .all(|source| self.source(source))
            && derive_provenance_record_id(record).ok() == Some(id)
    }

    fn entity(
        &self,
        id: SymbolId,
        language: &str,
        cancellation: &Cancellation,
    ) -> Result<bool, FirstSliceError> {
        let mut current = id;
        let mut visited = BTreeSet::new();
        loop {
            check_cancellation(cancellation)?;
            if !visited.insert(current) {
                return Ok(false);
            }
            let Some(entity) = unique(&self.primary.entities, &current) else {
                return Ok(false);
            };
            if unique(&self.supplemental.entities, &current) != Some(entity)
                || entity.repository != self.primary.document.repository
                || entity.generation != self.primary.document.generation
                || entity.language != language
                || !self.producer(entity.provenance, language)
                || !entity.evidence.derivation.is_empty()
                || !entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| self.source(source))
            {
                return Ok(false);
            }
            match entity.container {
                Some(ContainerRef::Entity(parent)) => current = parent,
                Some(ContainerRef::File(file)) => {
                    let Some(record) = unique(&self.primary.files, &file) else {
                        return Ok(false);
                    };
                    return Ok(entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == file)
                        && self.producer(record.provenance, language)
                        && record.evidence.derivation.is_empty()
                        && record.evidence.source.as_ref().is_some_and(|source| {
                            self.source(source)
                                && source.span().start_byte() == 0
                                && source.span().end_byte() == record.byte_length
                        }));
                }
                _ => return Ok(false),
            }
        }
    }

    fn site(
        &self,
        primary: &OccurrenceRecord,
        incoming: &OccurrenceRecord,
        cancellation: &Cancellation,
    ) -> Result<bool, FirstSliceError> {
        let language = incoming.syntax_kind.split('.').next().unwrap_or_default();
        let mut physical = incoming.clone();
        physical.id = primary.id;
        physical.target = primary.target.clone();
        physical.confidence = primary.confidence;
        if physical != *primary
            || !self.source(&incoming.source)
            || incoming.file != incoming.source.span().file()
            || incoming.repository != incoming.source.repository()
            || incoming.generation != incoming.source.generation()
            || incoming.evidence.source.as_ref() != Some(&incoming.source)
            || !incoming.evidence.derivation.is_empty()
            || !self.producer(incoming.provenance, language)
            || derive_occurrence_record_id(incoming).ok() != Some(incoming.id)
            || derive_occurrence_record_id(primary).ok() != Some(primary.id)
        {
            return Ok(false);
        }
        let Some(owner) = incoming.enclosing else {
            return Ok(false);
        };
        let Some(entity) = unique(&self.primary.entities, &owner) else {
            return Ok(false);
        };
        if !entity.evidence.source.as_ref().is_some_and(|source| {
            source.span().file() == incoming.file
                && source.span().start_byte() <= incoming.source.span().start_byte()
                && source.span().end_byte() >= incoming.source.span().end_byte()
        }) {
            return Ok(false);
        }
        self.entity(owner, language, cancellation)
    }
}

/// Prepared replacements whose source and authority closure is already retained.
pub(super) struct RepairPlan {
    removed: NormalizedIrDocument,
    added: NormalizedIrDocument,
}

/// Exclusive access prevents a frame change between admission and the final gate.
pub(super) struct AdmittedPlan<'a> {
    primary: &'a mut NormalizedIrDocument,
    plan: RepairPlan,
    retired: BTreeSet<FactId>,
}

/// Prepares exact replacements against the post-ordinary-recovery retained frame.
///
/// # Errors
/// Returns cancellation, incompatible document identity, or conflicting complete groups.
pub(super) fn prepare(
    primary: &NormalizedIrDocument,
    captured: &Captured,
    cancellation: &Cancellation,
) -> Result<RepairPlan, FirstSliceError> {
    let supplemental = &captured.document;
    merged_document_version(primary, supplemental)?;
    let mut call_spans = BTreeSet::new();
    for site in &supplemental.occurrences {
        check_cancellation(cancellation)?;
        if recoverable_call_site(site) {
            call_spans.insert(site.source.span());
        }
    }
    let custody = Custody {
        primary: Frame::new(primary, &call_spans, cancellation)?,
        supplemental: Frame::new(supplemental, &call_spans, cancellation)?,
    };
    let mut removed = NormalizedIrDocument::empty(primary.repository, primary.generation);
    let mut added = NormalizedIrDocument::empty(primary.repository, primary.generation);
    removed.version = primary.version;
    added.version = primary.version;
    let mut files = BTreeMap::new();
    let mut entities = BTreeSet::new();
    for (id, file) in &custody.primary.files {
        check_cancellation(cancellation)?;
        if let Some(file) = file {
            files.insert(*id, (file.content_hash, file.byte_length));
        }
    }
    for (id, entity) in &custody.primary.entities {
        check_cancellation(cancellation)?;
        if entity.is_some() {
            entities.insert(*id);
        }
    }
    for (&(span, group), incoming) in &custody.supplemental.groups {
        check_cancellation(cancellation)?;
        let Some(primary_group) = custody.primary.groups.get(&(span, group)) else {
            continue;
        };
        if incoming.len() != primary_group.len() {
            continue;
        }
        if incoming.iter().any(|site| python_import_alias(site)) {
            let ([old], [new]) = (primary_group.as_slice(), incoming.as_slice()) else {
                continue;
            };
            if !python_import_alias(old)
                || !matches!(old.target, OccurrenceTarget::Unresolved { .. })
                || !matches!(new.target, OccurrenceTarget::Resolved { .. })
            {
                continue;
            }
        }
        if captured.scope == RecoveryScope::UnresolvedTypeScriptModuleFields
            && (!unresolved_typescript_module_field_group(primary_group)
                || !incoming.iter().all(|site| module_field(site)))
        {
            continue;
        }
        let call = group == SiteGroup::Call;
        let imported = call || incoming.iter().any(|site| typescript_body_binding(site));
        if imported {
            let ([old], [new]) = (primary_group.as_slice(), incoming.as_slice()) else {
                continue;
            };
            if !matches!(old.target, OccurrenceTarget::Unresolved { .. })
                || !custody.imported_binding_target(new)
                || (call && (!recoverable_call_site(new) || old.confidence != new.confidence))
            {
                continue;
            }
        }
        let Some(expected) = incoming.first().and_then(|site| targets(site)) else {
            continue;
        };
        let mut replacements = Vec::new();
        let mut valid = true;
        for role in primary_group.iter().map(|site| site.role) {
            let Some(old) = unique(&custody.primary.sites, &(span, role)) else {
                valid = false;
                break;
            };
            let Some(new) = unique(&custody.supplemental.sites, &(span, role)) else {
                valid = false;
                break;
            };
            if targets(old).is_none()
                && !matches!(old.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == old.syntactic_text_hash)
            {
                valid = false;
                break;
            }
            let language = new.syntax_kind.split('.').next().unwrap_or_default();
            if !custody.site(old, new, cancellation)? {
                valid = false;
                break;
            }
            let Some(group) = targets(new) else {
                valid = false;
                break;
            };
            for target in &group {
                if !custody.entity(*target, language, cancellation)? {
                    valid = false;
                    break;
                }
            }
            if !valid {
                break;
            }
            if old != new {
                replacements.push((old, new));
            }
        }
        if !valid {
            continue;
        }
        // A projected or novel producer must not turn an otherwise unrelated
        // complete primary binding into a conflict. Compare groups only after
        // the actual consumer/provider/container authority has been admitted.
        if incoming
            .iter()
            .any(|site| targets(site).as_ref() != Some(&expected))
            || primary_group
                .iter()
                .filter_map(|site| targets(site))
                .any(|group| group != expected)
        {
            return Err(FirstSliceError::Identity);
        }
        let mut edges = Vec::new();
        let mut replaced_edges = Vec::new();
        // Planned occurrence IDs participate in the endpoint closure before commit.
        let virtual_ids = incoming.iter().map(|site| site.id).collect::<BTreeSet<_>>();
        let predicate = if call {
            RelationPredicate::Calls
        } else {
            RelationPredicate::RefersTo
        };
        for site in incoming {
            let mut found = BTreeSet::new();
            for &relation in custody
                .supplemental
                .edges
                .get(&site.id)
                .into_iter()
                .flatten()
            {
                check_cancellation(cancellation)?;
                let RelationEndpoint::Entity(target) = relation.object else {
                    valid = false;
                    break;
                };
                if relation.predicate != predicate
                    || relation.repository != primary.repository
                    || relation.generation != primary.generation
                    || !expected.contains(&target)
                    || !found.insert(target)
                    || relation.provenance != site.provenance
                    || relation.confidence != site.confidence
                    || relation.evidence_kind != EvidenceKind::Derived
                    || relation.evidence.source.as_ref() != Some(&site.source)
                    || !relation.evidence.derivation.is_empty()
                    || derive_relation_record_id(relation).ok() != Some(relation.id)
                    || !supplemental_relation_endpoint_resolves(
                        relation.subject,
                        primary.repository,
                        &files,
                        &entities,
                        &virtual_ids,
                    )
                    || !supplemental_relation_endpoint_resolves(
                        relation.object,
                        primary.repository,
                        &files,
                        &entities,
                        &virtual_ids,
                    )
                {
                    valid = false;
                    break;
                }
                if python_module_member_call(site) {
                    match custody.retired_python_call_edge(primary_group[0], relation) {
                        Ok(Some(edge)) => replaced_edges.push(edge.clone()),
                        Ok(None) => {}
                        Err(()) => {
                            valid = false;
                            break;
                        }
                    }
                } else if call && !custody.retained_owner_call(site, relation) {
                    let Some(edge) = custody.retained_site_call(primary_group[0], site, relation)
                    else {
                        valid = false;
                        break;
                    };
                    replaced_edges.push(edge.clone());
                }
                if let Some(existing) = custody.primary.relations.get(&relation.id) {
                    if *existing != Some(relation) {
                        valid = false;
                        break;
                    }
                } else {
                    edges.push(relation.clone());
                }
            }
            if found.iter().copied().collect::<Vec<_>>() != expected {
                valid = false;
            }
            if !valid {
                break;
            }
        }
        if !valid {
            continue;
        }
        for (old, new) in replacements {
            removed.occurrences.push(old.clone());
            added.occurrences.push(new.clone());
        }
        removed.relations.extend(replaced_edges);
        added.relations.extend(edges);
        if imported && !python_module_member_call(incoming[0]) {
            continue;
        }
        let detail = if python_module_member_call(incoming[0]) {
            "python-qualified-call-target-unavailable"
        } else if incoming[0].syntax_kind.ends_with("import_name.reference") {
            "ecmascript-import-name-target-unavailable"
        } else {
            "ecmascript-export-target-unavailable"
        };
        for &gap in custody.primary.gaps.get(&span).into_iter().flatten() {
            if gap.source.span() == span
                && incoming
                    .iter()
                    .all(|site| gap.source == site.source && gap.provenance == site.provenance)
                && gap.detail == detail
                && gap.domain == FactDomain::Relations
                && gap.evidence.source.as_ref() == Some(&gap.source)
                && gap.evidence.derivation.is_empty()
                && derive_skipped_region_id(gap).ok() == Some(gap.id)
            {
                removed.skipped_regions.push(gap.clone());
            }
        }
    }
    Ok(RepairPlan { removed, added })
}

fn references_retired(
    document: &NormalizedIrDocument,
    retired: &BTreeSet<FactId>,
    removed_edges: &[RelationRecord],
    cancellation: &Cancellation,
) -> Result<bool, FirstSliceError> {
    let is_retired =
        |reference: &FactRef| matches!(reference, FactRef::Fact(id) if retired.contains(id));
    let mut expected = BTreeMap::new();
    for edge in removed_edges {
        check_cancellation(cancellation)?;
        if expected.insert(edge.id, edge).is_some() {
            return Ok(true);
        }
    }
    for relation in &document.relations {
        check_cancellation(cancellation)?;
        if !removed_edges.is_empty() && retired.contains(&relation.id) {
            if expected.remove(&relation.id) != Some(relation) {
                return Ok(true);
            }
            continue;
        }
        if [relation.subject, relation.object].iter().any(
            |endpoint| matches!(endpoint, RelationEndpoint::Occurrence(id) if retired.contains(id)),
        ) {
            return Ok(true);
        }
    }
    if !expected.is_empty() {
        return Ok(true);
    }
    for record in &document.provenance {
        check_cancellation(cancellation)?;
        if record.derivation_parents.iter().any(is_retired) {
            return Ok(true);
        }
    }
    let evidence = document
        .files
        .iter()
        .map(|row| (row.provenance, &row.evidence))
        .chain(
            document
                .entities
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .occurrences
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .relations
                .iter()
                .filter(|row| !retired.contains(&row.id))
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .source_mappings
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .coverage_records
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .skipped_regions
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .diagnostics
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        )
        .chain(
            document
                .extensions
                .iter()
                .map(|row| (row.provenance, &row.evidence)),
        );
    for (provenance, evidence) in evidence {
        check_cancellation(cancellation)?;
        if retired.contains(&provenance) || evidence.derivation.iter().any(is_retired) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn encoded_bytes(
    document: &NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<u64, FirstSliceError> {
    struct Counter<'a> {
        count: SerializedSizeCounter,
        cancellation: &'a Cancellation,
    }
    impl std::io::Write for Counter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.cancellation
                .check()
                .map_err(|_| std::io::Error::other("cancelled"))?;
            std::io::Write::write(&mut self.count, bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter {
        count: SerializedSizeCounter::default(),
        cancellation,
    };
    if serde_json::to_writer(&mut counter, document).is_err() {
        check_cancellation(cancellation)?;
        return Err(FirstSliceError::Limits);
    }
    Ok(counter.count.bytes)
}

impl RepairPlan {
    /// The configured compiler projector supplies source-owned native preimages and new Rule provenance.
    pub(super) fn compiler_names(
        removed: NormalizedIrDocument,
        added: NormalizedIrDocument,
    ) -> Self {
        Self { removed, added }
    }

    /// Admits nested/encoded growth and reserves without changing semantic records.
    ///
    /// # Errors
    /// Returns changed/dependent-fact, quota, allocation, or cancellation refusal.
    pub(super) fn admit<'a>(
        self,
        primary: &'a mut NormalizedIrDocument,
        limits: &IrLimits,
        cancellation: &Cancellation,
    ) -> Result<AdmittedPlan<'a>, FirstSliceError> {
        self.admit_in(
            primary,
            limits,
            Some(limits.max_document_bytes),
            cancellation,
        )
    }

    /// Admits replacements into a generation with separately reserved workspace.
    pub(super) fn admit_generation<'a>(
        self,
        primary: &'a mut NormalizedIrDocument,
        limits: &IrLimits,
        cancellation: &Cancellation,
    ) -> Result<AdmittedPlan<'a>, FirstSliceError> {
        self.admit_in(primary, limits, None, cancellation)
    }

    fn admit_in<'a>(
        self,
        primary: &'a mut NormalizedIrDocument,
        limits: &IrLimits,
        encoded_document_limit: Option<usize>,
        cancellation: &Cancellation,
    ) -> Result<AdmittedPlan<'a>, FirstSliceError> {
        let retired = self
            .removed
            .occurrences
            .iter()
            .map(|site| site.id)
            .chain(self.removed.skipped_regions.iter().map(|gap| gap.id))
            .chain(self.removed.relations.iter().map(|edge| edge.id))
            .collect::<BTreeSet<_>>();
        let mut current_sites = BTreeMap::new();
        let mut current_gaps = BTreeMap::new();
        for site in &primary.occurrences {
            check_cancellation(cancellation)?;
            if retired.contains(&site.id) {
                insert(&mut current_sites, site.id, site);
            }
        }
        for gap in &primary.skipped_regions {
            check_cancellation(cancellation)?;
            if retired.contains(&gap.id) {
                insert(&mut current_gaps, gap.id, gap);
            }
        }
        for old in &self.removed.occurrences {
            if unique(&current_sites, &old.id) != Some(old) {
                return Err(FirstSliceError::Identity);
            }
        }
        for old in &self.removed.skipped_regions {
            if unique(&current_gaps, &old.id) != Some(old) {
                return Err(FirstSliceError::Identity);
            }
        }
        if references_retired(primary, &retired, &self.removed.relations, cancellation)? {
            return Err(FirstSliceError::Identity);
        }
        let added = measure_append_usage(&self.added, limits, cancellation)?;
        measure_append_usage(primary, limits, cancellation)?
            .checked_sub(measure_append_usage(&self.removed, limits, cancellation)?)
            .and_then(|usage| usage.checked_add(added, limits))
            .map_err(|error| map_ir_usage_error(error, cancellation))?;
        if let Some(limit) = encoded_document_limit {
            self.check_encoded_growth(primary, limit, cancellation)?;
        }
        primary
            .entities
            .try_reserve_exact(self.added.entities.len())
            .map_err(|_| FirstSliceError::Limits)?;
        primary
            .extensions
            .try_reserve_exact(self.added.extensions.len())
            .map_err(|_| FirstSliceError::Limits)?;
        primary
            .occurrences
            .try_reserve_exact(self.added.occurrences.len())
            .map_err(|_| FirstSliceError::Limits)?;
        primary
            .relations
            .try_reserve_exact(self.added.relations.len())
            .map_err(|_| FirstSliceError::Limits)?;
        primary
            .provenance
            .try_reserve_exact(self.added.provenance.len())
            .map_err(|_| FirstSliceError::Limits)?;
        Ok(AdmittedPlan {
            primary,
            plan: self,
            retired,
        })
    }

    fn check_encoded_growth(
        &self,
        primary: &NormalizedIrDocument,
        limit: usize,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        let removed_bytes = encoded_bytes(&self.removed, cancellation)?;
        let added_bytes = encoded_bytes(&self.added, cancellation)?;
        // Separate JSON arrays include only their internal commas. Joining
        // the kept and added records or splitting the removed ones changes one.
        let encoded = encoded_bytes(primary, cancellation)?
            .checked_sub(removed_bytes)
            .and_then(|bytes| bytes.checked_add(added_bytes))
            .and_then(|bytes| {
                bytes.checked_add(
                    u64::from(
                        primary.relations.len() > self.removed.relations.len()
                            && !self.added.relations.is_empty(),
                    ) + u64::from(!primary.entities.is_empty() && !self.added.entities.is_empty())
                        + u64::from(
                            !primary.extensions.is_empty() && !self.added.extensions.is_empty(),
                        ),
                )
            })
            .and_then(|bytes| {
                bytes.checked_sub(u64::from(
                    primary.relations.len() > self.removed.relations.len()
                        && !self.removed.relations.is_empty(),
                ))
            })
            .and_then(|bytes| {
                bytes.checked_add(u64::from(
                    !primary.provenance.is_empty() && !self.added.provenance.is_empty(),
                ))
            })
            .and_then(|bytes| {
                bytes.checked_sub(u64::from(
                    primary.skipped_regions.len() > self.removed.skipped_regions.len()
                        && !self.removed.skipped_regions.is_empty(),
                ))
            })
            .ok_or(FirstSliceError::Limits)?;
        if encoded > u64::try_from(limit).map_err(|_| FirstSliceError::Limits)? {
            return Err(FirstSliceError::Limits);
        }
        Ok(())
    }
}

impl AdmittedPlan<'_> {
    /// Checks cancellation once more and then commits without fallible operations.
    ///
    /// # Errors
    /// Returns cancellation while leaving all semantic records unchanged.
    pub(super) fn commit(self, cancellation: &Cancellation) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        let Self {
            primary,
            plan,
            retired,
        } = self;
        // No fallible work follows this gate. Definitions and entity identities
        // remain in place; changed semantic fields carry their valid new fact IDs.
        primary
            .occurrences
            .retain(|site| !retired.contains(&site.id));
        primary
            .skipped_regions
            .retain(|gap| !retired.contains(&gap.id));
        primary.entities.extend(plan.added.entities);
        primary.extensions.extend(plan.added.extensions);
        primary.occurrences.extend(plan.added.occurrences);
        if !plan.removed.relations.is_empty() {
            primary.relations.retain(|edge| !retired.contains(&edge.id));
        }
        primary.relations.extend(plan.added.relations);
        primary.provenance.extend(plan.added.provenance);
        Ok(())
    }
}

/// Recovers module fields and imported uses after retaining ordinary relations.
///
/// # Errors
/// Returns identity, dependency, quota, allocation, or cancellation refusal before module commit.
pub(super) fn recover(
    primary: &mut NormalizedIrDocument,
    captured: Option<&Captured>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    if let Some(captured) = captured {
        let plan = prepare(primary, captured, cancellation)?;
        if plan.removed.occurrences.is_empty()
            && plan.added.relations.is_empty()
            && plan.removed.skipped_regions.is_empty()
        {
            return Ok(());
        }
        // Python import and member-call repair updates the retained catalog.
        // Only individual worker payloads cross the wire.
        let admitted = if captured
            .document
            .occurrences
            .iter()
            .all(|site| python_import_alias(site) || python_module_member_call(site))
        {
            plan.admit_generation(primary, limits, cancellation)?
        } else {
            plan.admit(primary, limits, cancellation)?
        };
        admitted.commit(cancellation)?;
    }
    Ok(())
}
