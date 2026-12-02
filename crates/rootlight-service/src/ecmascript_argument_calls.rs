//! Associates independently proven call sites with their written callback owner.

use rootlight_ir::{
    FactRef, IrLimits, OccurrenceTarget, RelationEndpoint, RelationPredicate, RelationRecord,
    derive_occurrence_record_id, derive_relation_record_id,
};

use super::*;

pub(super) const REVISION: &[u8] = b"ecmascript.native-argument-owner/3";

pub(super) struct ArgumentCallOwners {
    pub content: ContentHash,
    pub sites: Vec<(SourceSpan, SourceSpan)>,
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    owners: &BTreeMap<FileId, ArgumentCallOwners>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    if owners.is_empty() {
        return Ok(());
    }
    let eligible: BTreeMap<_, _> = argument_sites(document, owners, cancellation)?
        .into_iter()
        .filter(|(_, (site, owner))| {
            native_dispatch(&site.syntax_kind) && site.enclosing != Some(*owner)
        })
        .collect();
    if eligible.is_empty() {
        return Ok(());
    }
    let identities: BTreeSet<_> = eligible.values().map(|(site, _)| site.id).collect();
    let protected = typescript_value_bindings::referenced_facts(document, cancellation)?;
    let mut edges = BTreeMap::<FactId, Vec<&RelationRecord>>::new();
    let mut caller_owned = BTreeSet::new();
    for edge in &document.relations {
        check_cancellation(cancellation)?;
        if let RelationEndpoint::Occurrence(site) = edge.subject
            && identities.contains(&site)
        {
            edges.entry(site).or_default().push(edge);
        } else if edge.predicate == RelationPredicate::Calls
            && let Some(evidence) = &edge.evidence.source
            && eligible.contains_key(&evidence.span())
        {
            caller_owned.insert(evidence.span());
        }
    }
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    removed.version = document.version;
    added.version = document.version;
    for (old, owner) in eligible.into_values() {
        check_cancellation(cancellation)?;
        let outgoing = edges.get(&old.id).map(Vec::as_slice).unwrap_or_default();
        if protected.contains(&old.id)
            || caller_owned.contains(&old.source.span())
            || outgoing.iter().any(|edge| protected.contains(&edge.id))
        {
            continue;
        }
        let mut site = old.clone();
        site.enclosing = Some(owner);
        site.id = derive_occurrence_record_id(&site).map_err(|_| FirstSliceError::Identity)?;
        for original in outgoing {
            let mut relation = (*original).clone();
            relation.subject = RelationEndpoint::Occurrence(site.id);
            for parent in &mut relation.evidence.derivation {
                if *parent == FactRef::Fact(old.id) {
                    *parent = FactRef::Fact(site.id);
                }
            }
            relation.evidence.derivation.sort_unstable();
            relation.id =
                derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
            if let OccurrenceTarget::Resolved { symbol } = site.target
                && outgoing.len() == 1
                && relation.predicate == RelationPredicate::Calls
                && relation.object == RelationEndpoint::Entity(symbol)
                && relation.evidence.source.as_ref() == Some(&site.source)
            {
                added
                    .relations
                    .push(caller_edge(&relation, site.id, owner)?);
            }
            removed.relations.push((*original).clone());
            added.relations.push(relation);
        }
        removed.occurrences.push(old.clone());
        added.occurrences.push(site);
    }
    if !removed.occurrences.is_empty() {
        supplemental_module_occurrences::RepairPlan::compiler_names(removed, added)
            .admit_generation(document, limits, cancellation)?
            .commit(cancellation)?;
    }
    Ok(())
}

fn argument_sites<'a>(
    document: &'a NormalizedIrDocument,
    owners: &BTreeMap<FileId, ArgumentCallOwners>,
    cancellation: &Cancellation,
) -> Result<BTreeMap<SourceSpan, (&'a OccurrenceRecord, SymbolId)>, FirstSliceError> {
    let mut closures = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.kind == EntityKind::Closure
            && let Some(source) = &entity.evidence.source
            && owners
                .get(&source.span().file())
                .is_some_and(|entry| source.content_hash() == entry.content)
        {
            closures
                .entry(source.span())
                .and_modify(|slot| *slot = None)
                .or_insert(Some(entity.id));
        }
    }
    let mut sites = BTreeMap::new();
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        if site.role != OccurrenceRole::CallSite
            || site.repository != document.repository
            || site.generation != document.generation
            || site.source.span().file() != site.file
        {
            continue;
        }
        let Some(entry) = owners
            .get(&site.file)
            .filter(|entry| site.source.content_hash() == entry.content)
        else {
            continue;
        };
        let Ok(at) = entry
            .sites
            .binary_search_by_key(&site.source.span(), |&(span, _)| span)
        else {
            continue;
        };
        sites
            .entry(site.source.span())
            .and_modify(|slot| *slot = None)
            .or_insert(Some((site, entry.sites[at].1)));
    }
    Ok(sites
        .into_iter()
        .filter_map(|(span, value)| {
            let (site, extent) = value?;
            let owner = closures.get(&extent).copied().flatten()?;
            Some((span, (site, owner)))
        })
        .collect())
}

pub(super) fn complete_typescript_calls(
    document: &mut NormalizedIrDocument,
    owners: &BTreeMap<FileId, ArgumentCallOwners>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    if owners.is_empty() {
        return Ok(());
    }
    let callable: BTreeSet<_> = document
        .entities
        .iter()
        .filter(|entity| {
            entity.language == "typescript"
                && matches!(
                    entity.kind,
                    EntityKind::Function
                        | EntityKind::Method
                        | EntityKind::Closure
                        | EntityKind::Constructor
                )
        })
        .map(|entity| entity.id)
        .collect();
    let mut sites = BTreeMap::new();
    let mut spans = BTreeSet::new();
    for (span, (site, owner)) in argument_sites(document, owners, cancellation)? {
        check_cancellation(cancellation)?;
        if site.enclosing == Some(owner)
            && site.syntax_kind.starts_with("typescript.")
            && let OccurrenceTarget::Resolved { symbol } = site.target
            && callable.contains(&symbol)
        {
            sites.insert(site.id, (site, owner, symbol));
            spans.insert(span);
        }
    }
    if sites.is_empty() {
        return Ok(());
    }
    let mut outgoing = BTreeMap::new();
    let mut existing_callers = BTreeSet::new();
    for edge in &document.relations {
        check_cancellation(cancellation)?;
        match edge.subject {
            RelationEndpoint::Occurrence(site) if sites.contains_key(&site) => {
                outgoing
                    .entry(site)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(edge));
            }
            RelationEndpoint::Entity(_) if edge.predicate == RelationPredicate::Calls => {
                if let Some(source) = edge.evidence.source.as_ref()
                    && spans.contains(&source.span())
                {
                    existing_callers.insert(source);
                }
            }
            _ => {}
        }
    }
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    added.version = document.version;
    for (identity, (site, owner, target)) in sites {
        check_cancellation(cancellation)?;
        let Some(Some(edge)) = outgoing.get(&identity) else {
            continue;
        };
        if !existing_callers.contains(&site.source)
            && edge.predicate == RelationPredicate::Calls
            && edge.object == RelationEndpoint::Entity(target)
            && edge.evidence.source.as_ref() == Some(&site.source)
            && edge.provenance == site.provenance
        {
            added.relations.push(caller_edge(edge, identity, owner)?);
        }
    }
    if !added.relations.is_empty() {
        let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
        removed.version = document.version;
        supplemental_module_occurrences::RepairPlan::compiler_names(removed, added)
            .admit_generation(document, limits, cancellation)?
            .commit(cancellation)?;
    }
    Ok(())
}

pub(super) fn caller_edge(
    occurrence_edge: &RelationRecord,
    site: FactId,
    owner: SymbolId,
) -> Result<RelationRecord, FirstSliceError> {
    let mut result = occurrence_edge.clone();
    result.subject = RelationEndpoint::Entity(owner);
    result
        .evidence
        .derivation
        .extend([FactRef::Fact(site), FactRef::Entity(owner)]);
    result.evidence.derivation.sort_unstable();
    result.evidence.derivation.dedup();
    result.id = derive_relation_record_id(&result).map_err(|_| FirstSliceError::Identity)?;
    Ok(result)
}

fn native_dispatch(kind: &str) -> bool {
    matches!(
        kind,
        "typescript.unproved_invocation.call"
            | "javascript.unproved_invocation.call"
            | "typescript.member_call.call"
            | "javascript.member_call.call"
            | "typescript.direct_module_call_site.call"
            | "typescript.unproved_constructor.call"
            | "javascript.unproved_constructor.call"
            | "typescript.direct_module_constructor.call"
            | "typescript.direct_module_function_constructor.call"
            | "typescript.direct_block_constructor.call"
            | "typescript.direct_block_function_constructor.call"
            | "javascript.bound_function_constructor.call"
            | "ecmascript.immediate_function.call"
    )
}
