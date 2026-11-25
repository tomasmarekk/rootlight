//! Replaces an exact TypeScript alias pair and its native RefersTo edges atomically.
//! Owned edges retain the structural provenance marker on base targets so a
//! later pass can restore the graph even when compiler selection disappears.

use super::*;
use crate::typescript::aliased_imports::{PackageRelations, Proof, Selection, is_site};
use rootlight_ir::{CoverageStatus, IrDocumentUsageError};

const RULE: &str = "typescript-compiler-aliased-import-v1.host-selected-programs";
const DIRECT_RULE: &str = "typescript-compiler-direct-augmentation-v1.host-selected-programs";
const MAX_TARGETS: usize = 64;
const MAX_PARENT_WATCHES: usize = MAX_TARGETS * 16;
const MAX_DIRECT_PARENT_WORK: usize = 65_536;

enum Dependency {
    Package { replacement: FactId },
    Alias { referenced: bool },
    Direct { references: u8 },
}

const DIRECT_EVIDENCE_REFERENCE: u8 = 1;
const DIRECT_PROVENANCE_REFERENCE: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum DirectParentStop {
    WorkBound,
    WatchSetBound,
    InvalidNativeEdgeIdentity,
    DuplicateNativeProducer,
    UnexpectedPrewatchedOccurrence,
}

#[derive(Default)]
struct DirectParentWatchCounts {
    unknown_target_rows: usize,
    oversized_candidate_rows: usize,
}

#[derive(Default, serde::Serialize)]
struct DirectParentSealCounts {
    watched_ids: usize,
    native_producers_expected: usize,
    native_producers_missing: usize,
    duplicate_native_producer_before_stop: usize,
    unknown_target_rows: usize,
    oversized_candidate_rows: usize,
    watches_missing_check: usize,
    watches_legacy_overlap: usize,
    watches_package_overlap: usize,
    watches_with_early_evidence: usize,
    watches_with_evidence: usize,
    watches_with_provenance: usize,
    eligible_watches: usize,
}

#[derive(serde::Serialize)]
struct DirectParentSealTrace {
    schema: &'static str,
    outcome: &'static str,
    stop: Option<DirectParentStop>,
    work: usize,
    work_bound: usize,
    watch_counts_partial: bool,
    counts: DirectParentSealCounts,
}

#[derive(Default)]
struct DirectParentProbe {
    watched: BTreeSet<FactId>,
    evidence: BTreeSet<FactId>,
    native: BTreeMap<FactId, Option<usize>>,
    work: usize,
    stop: Option<DirectParentStop>,
    counts: Option<DirectParentWatchCounts>,
    prewatched: bool,
}

impl DirectParentProbe {
    fn charge(&mut self, amount: usize) -> bool {
        self.work = self.work.saturating_add(amount);
        if self.work >= MAX_DIRECT_PARENT_WORK {
            self.stop.get_or_insert(DirectParentStop::WorkBound);
        }
        self.stop.is_none()
    }

    fn seal(
        mut self,
        checks: Option<&BTreeMap<FactId, Dependency>>,
    ) -> Option<DirectParentCustody> {
        let watch_counts_partial = self.stop.is_some();
        let checked = checks.is_some()
            && !watch_counts_partial
            && self.charge(self.watched.len() + self.native.len());
        if let Some(watch_counts) = &self.counts {
            self.seal_trace(checks, watch_counts, watch_counts_partial)
                .emit();
        }
        if !checked {
            return None;
        }
        let checks = checks?;
        let safe: BTreeSet<_> = self
            .watched
            .into_iter()
            .filter(|id| {
                !self.evidence.contains(id)
                    && matches!(checks.get(id), Some(Dependency::Direct { references: 0 }))
            })
            .collect();
        let native_producers = self
            .native
            .into_iter()
            .map(|(id, ordinal)| ordinal.map(|ordinal| (id, ordinal)))
            .collect::<Option<BTreeMap<_, _>>>()?;
        (!safe.is_empty()).then_some(DirectParentCustody {
            safe,
            native_producers,
            work: self.work,
        })
    }

    fn seal_trace(
        &self,
        checks: Option<&BTreeMap<FactId, Dependency>>,
        watch_counts: &DirectParentWatchCounts,
        watch_counts_partial: bool,
    ) -> DirectParentSealTrace {
        let mut counts = DirectParentSealCounts {
            watched_ids: self.watched.len(),
            native_producers_expected: self.native.len(),
            native_producers_missing: self
                .native
                .values()
                .filter(|ordinal| ordinal.is_none())
                .count(),
            duplicate_native_producer_before_stop: usize::from(
                self.stop == Some(DirectParentStop::DuplicateNativeProducer),
            ),
            unknown_target_rows: watch_counts.unknown_target_rows,
            oversized_candidate_rows: watch_counts.oversized_candidate_rows,
            ..DirectParentSealCounts::default()
        };
        for id in &self.watched {
            let early_evidence = self.evidence.contains(id);
            counts.watches_with_early_evidence += usize::from(early_evidence);
            let evidence = match checks.and_then(|checks| checks.get(id)) {
                Some(Dependency::Direct { references }) => {
                    counts.eligible_watches += usize::from(!early_evidence && *references == 0);
                    counts.watches_with_provenance +=
                        usize::from(*references & DIRECT_PROVENANCE_REFERENCE != 0);
                    early_evidence || *references & DIRECT_EVIDENCE_REFERENCE != 0
                }
                Some(Dependency::Alias { .. }) => {
                    counts.watches_legacy_overlap += 1;
                    early_evidence
                }
                Some(Dependency::Package { .. }) => {
                    counts.watches_package_overlap += 1;
                    early_evidence
                }
                None => {
                    counts.watches_missing_check += 1;
                    early_evidence
                }
            };
            counts.watches_with_evidence += usize::from(evidence);
        }
        let outcome = match (
            self.stop,
            counts.watched_ids,
            checks.is_some(),
            counts.native_producers_missing,
            counts.eligible_watches,
        ) {
            (Some(_), ..) => "stopped",
            (None, 0, ..) => "watch_selection_empty",
            (None, _, false, ..) => "checks_unavailable",
            (None, _, true, 1.., _) => "native_producers_missing",
            (None, _, true, 0, 0) => "eligible_selection_empty",
            _ => "sealed",
        };
        DirectParentSealTrace {
            schema: "rootlight.typescript-direct-augmentation-parent-custody/1",
            outcome,
            stop: self.stop,
            work: self.work,
            work_bound: MAX_DIRECT_PARENT_WORK,
            watch_counts_partial,
            counts,
        }
    }
}

impl DirectParentSealTrace {
    fn emit(&self) {
        use std::io::Write as _;

        if let Ok(mut line) = serde_json::to_vec(self)
            && line.len() < 1024
        {
            line.push(b'\n');
            let _ = std::io::stderr().lock().write_all(&line);
        }
    }
}

pub(super) struct DirectParentCustody {
    safe: BTreeSet<FactId>,
    pub(super) native_producers: BTreeMap<FactId, usize>,
    pub(super) work: usize,
}

/// Watches possible native retirements before the final package provenance walk.
#[derive(Default)]
pub(super) struct ParentProbe {
    watched: BTreeSet<FactId>,
    checks: Option<BTreeMap<FactId, Dependency>>,
    exhausted: bool,
    work: usize,
    direct: Option<DirectParentProbe>,
}

impl ParentProbe {
    pub(super) fn with_direct(native: Option<&BTreeSet<FactId>>, diagnostics: bool) -> Self {
        Self {
            direct: native.map(|ids| DirectParentProbe {
                native: ids.iter().map(|&id| (id, None)).collect(),
                work: ids.len(),
                counts: diagnostics.then(DirectParentWatchCounts::default),
                ..DirectParentProbe::default()
            }),
            ..Self::default()
        }
    }

    /// Adds authenticated direct identities to the existing package parent lookup.
    pub(super) fn prime_direct(
        &mut self,
        sites: &[&OccurrenceRecord],
        package: &BTreeMap<FactId, FactId>,
    ) {
        if sites.is_empty()
            || sites.iter().any(|site| match &site.target {
                OccurrenceTarget::Resolved { .. } => false,
                OccurrenceTarget::Candidates { symbols, .. } => symbols.len() > MAX_TARGETS,
                OccurrenceTarget::Unresolved { .. } => true,
            })
        {
            return;
        }
        for site in sites {
            self.watch_direct(site);
        }
        let Some(probe) = self.direct.as_mut().filter(|probe| probe.stop.is_none()) else {
            return;
        };
        if !probe.charge(sites.len() + package.len() + probe.watched.len()) {
            return;
        }
        probe.prewatched = true;
        let mut checks: BTreeMap<_, _> = package
            .iter()
            .map(|(&id, &replacement)| (id, Dependency::Package { replacement }))
            .collect();
        for &id in &probe.watched {
            checks
                .entry(id)
                .or_insert(Dependency::Direct { references: 0 });
        }
        self.checks = Some(checks);
    }

    pub(super) fn observe_native_provenance(&mut self, ordinal: usize, row: &ProvenanceRecord) {
        // These records already pass through the package parent walk. The later
        // direct proof independently checks the pinned row and structural authority.
        if row.rule.as_deref() != Some("rootlight.project-structural.v1") {
            return;
        }
        if let Some(probe) = self.direct.as_mut().filter(|probe| probe.stop.is_none())
            && !probe.native.is_empty()
            && probe.charge(1)
            && let Some(occupied) = probe.native.get_mut(&row.id)
            && occupied.replace(ordinal).is_some()
        {
            probe.stop = Some(DirectParentStop::DuplicateNativeProducer);
        }
    }

    pub(super) fn watch_direct(&mut self, site: &OccurrenceRecord) {
        let Some(probe) = self.direct.as_mut().filter(|probe| probe.stop.is_none()) else {
            return;
        };
        if probe.prewatched {
            if !probe.watched.contains(&site.id) {
                probe.stop = Some(DirectParentStop::UnexpectedPrewatchedOccurrence);
            }
            return;
        }
        let targets = match &site.target {
            OccurrenceTarget::Resolved { symbol } => std::slice::from_ref(symbol),
            OccurrenceTarget::Candidates { symbols, .. } if symbols.len() <= MAX_TARGETS => {
                symbols.as_slice()
            }
            OccurrenceTarget::Candidates { .. } => {
                if let Some(counts) = &mut probe.counts {
                    counts.oversized_candidate_rows += 1;
                }
                return;
            }
            OccurrenceTarget::Unresolved { .. } => {
                if let Some(counts) = &mut probe.counts {
                    counts.unknown_target_rows += 1;
                }
                return;
            }
        };
        if !probe.charge(1 + targets.len()) {
            return;
        }
        if probe.watched.len() + 1 + targets.len() > MAX_PARENT_WATCHES {
            probe.stop = Some(DirectParentStop::WatchSetBound);
            return;
        }
        probe.watched.insert(site.id);
        for &target in targets {
            let Ok(native) = edge(site, target, None) else {
                probe.stop = Some(DirectParentStop::InvalidNativeEdgeIdentity);
                return;
            };
            probe.watched.insert(native.id);
        }
    }

    fn remember_early_evidence(&mut self, id: FactId) {
        if let Some(probe) = self.direct.as_mut().filter(|probe| probe.stop.is_none())
            && probe.charge(1)
        {
            probe.evidence.insert(id);
        }
    }

    pub(super) fn check_evidence(
        &mut self,
        parents: &[FactRef],
        package: &BTreeMap<FactId, FactId>,
    ) -> bool {
        parents.iter().any(|parent| {
            let FactRef::Fact(id) = parent else {
                return false;
            };
            if let Some(checks) = &mut self.checks {
                match checks.get_mut(id) {
                    Some(Dependency::Package { .. }) => true,
                    Some(Dependency::Direct { references }) => {
                        *references |= DIRECT_EVIDENCE_REFERENCE;
                        false
                    }
                    _ => false,
                }
            } else {
                self.remember_early_evidence(*id);
                package.contains_key(id)
            }
        })
    }

    pub(super) fn watch(&mut self, site: &OccurrenceRecord) {
        if self.exhausted {
            return;
        }
        let targets = match &site.target {
            OccurrenceTarget::Resolved { symbol } => std::slice::from_ref(symbol),
            OccurrenceTarget::Candidates { symbols, .. } if symbols.len() <= MAX_TARGETS => {
                symbols.as_slice()
            }
            _ => return,
        };
        self.work += 1 + targets.len();
        self.watched.insert(site.id);
        for &target in targets {
            let Ok(native) = edge(site, target, None) else {
                self.exhausted = true;
                return;
            };
            self.watched.insert(native.id);
        }
        self.exhausted = self.work >= MAX_PARENT_WATCHES;
    }

    /// Closes the watch set before the remaining, mandatory parent lookups.
    pub(super) fn finish_occurrences(&mut self, package: &BTreeMap<FactId, FactId>) {
        let legacy = !self.exhausted && !self.watched.is_empty();
        if self.direct.as_ref().is_some_and(|probe| probe.prewatched)
            && let Some(checks) = &mut self.checks
        {
            if legacy {
                self.work += self.watched.len() * 2;
                for &id in &self.watched {
                    let dependency = checks
                        .entry(id)
                        .or_insert(Dependency::Alias { referenced: false });
                    if let Dependency::Direct { references } = dependency {
                        *dependency = Dependency::Alias {
                            referenced: *references != 0,
                        };
                    }
                }
            }
            return;
        }
        if let Some(probe) = &mut self.direct
            && probe.stop.is_none()
            && !probe.watched.is_empty()
        {
            let package_work = if legacy { 0 } else { package.len() };
            probe.charge(package_work + probe.watched.len() * 2);
        }
        let direct = self
            .direct
            .as_ref()
            .filter(|probe| probe.stop.is_none() && !probe.watched.is_empty());
        if !legacy && direct.is_none() {
            return;
        }
        let _ = self.checks.get_or_insert_with(|| {
            if legacy {
                self.work += package.len() + self.watched.len() * 2;
            }
            let mut checks: BTreeMap<_, _> = package
                .iter()
                .map(|(&id, &replacement)| (id, Dependency::Package { replacement }))
                .collect();
            if legacy {
                for &id in &self.watched {
                    checks
                        .entry(id)
                        .or_insert(Dependency::Alias { referenced: false });
                }
            }
            if let Some(probe) = direct {
                for &id in &probe.watched {
                    checks
                        .entry(id)
                        .or_insert(Dependency::Direct { references: 0 });
                }
            }
            checks
        });
    }

    pub(super) fn check(&mut self, parents: &[FactRef]) -> Option<bool> {
        let checks = self.checks.as_mut()?;
        Some(parents.iter().any(|parent| {
            let FactRef::Fact(id) = parent else {
                return false;
            };
            match checks.get_mut(id) {
                Some(Dependency::Package { .. }) => true,
                Some(Dependency::Alias { referenced }) => {
                    *referenced = true;
                    false
                }
                Some(Dependency::Direct { references }) => {
                    *references |= DIRECT_PROVENANCE_REFERENCE;
                    false
                }
                None => false,
            }
        }))
    }

    pub(super) fn remap_relation_parent(
        &mut self,
        id: FactId,
        package: &BTreeMap<FactId, FactId>,
    ) -> Option<FactId> {
        let Some(checks) = &mut self.checks else {
            return package.get(&id).copied();
        };
        match checks.get_mut(&id) {
            Some(Dependency::Package { replacement }) => {
                let replacement = *replacement;
                // A changed parent belongs to its current identity. Only a
                // changed reference needs this second, optional lookup.
                if let Some(probe) = self.direct.as_mut().filter(|probe| probe.stop.is_none())
                    && probe.charge(1)
                    && let Some(Dependency::Direct { references }) = checks.get_mut(&replacement)
                {
                    *references |= DIRECT_EVIDENCE_REFERENCE;
                }
                Some(replacement)
            }
            Some(Dependency::Direct { references }) => {
                *references |= DIRECT_EVIDENCE_REFERENCE;
                None
            }
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn seal(self, document: &NormalizedIrDocument) -> ParentCustody {
        self.seal_both(document).0
    }

    pub(super) fn seal_both(
        mut self,
        document: &NormalizedIrDocument,
    ) -> (ParentCustody, Option<DirectParentCustody>) {
        let direct = self
            .direct
            .take()
            .and_then(|probe| probe.seal(self.checks.as_ref()));
        let legacy = self.checks.map_or_else(
            || ParentCustody {
                work: self.work,
                ..ParentCustody::default()
            },
            |checks| ParentCustody {
                safe: self
                    .watched
                    .into_iter()
                    .filter(|id| {
                        matches!(
                            checks.get(id),
                            Some(Dependency::Alias { referenced: false })
                        )
                    })
                    .collect(),
                frame: Some(ParentCustody::frame(document)),
                work: self.work,
            },
        );
        (legacy, direct)
    }
}

#[derive(Default)]
pub(super) struct ParentCustody {
    safe: BTreeSet<FactId>,
    frame: Option<(
        rootlight_ids::RepositoryId,
        rootlight_ids::GenerationId,
        usize,
        usize,
    )>,
    pub(super) work: usize,
}

impl ParentCustody {
    // The package publisher hands custody directly to alias selection without
    // another mutation. Standalone and invalidation paths supply no witness.
    fn frame(
        document: &NormalizedIrDocument,
    ) -> (
        rootlight_ids::RepositoryId,
        rootlight_ids::GenerationId,
        usize,
        usize,
    ) {
        (
            document.repository,
            document.generation,
            document.provenance.as_ptr() as usize,
            document.provenance.len(),
        )
    }

    fn covers(
        &self,
        document: &NormalizedIrDocument,
        retired: &BTreeMap<FactId, FactId>,
        work: &mut ResolutionWorkBudget,
    ) -> Result<bool, ResolutionError> {
        if self.frame != Some(Self::frame(document)) || self.safe.is_empty() {
            return Ok(false);
        }
        work.consume_many(retired.len())?;
        Ok(retired.keys().all(|id| self.safe.contains(id)))
    }
}

fn invalid() -> ResolutionError {
    ResolutionError::UnsupportedIdentityRemap
}

pub(super) fn owns(producer: &ProvenanceRecord) -> bool {
    matches!(producer.rule.as_deref(), Some(RULE | DIRECT_RULE))
}

fn charge(work: &mut ResolutionWorkBudget, counts: &[usize]) -> Result<(), ResolutionError> {
    let amount = counts
        .iter()
        .try_fold(0_usize, |sum, count| sum.checked_add(*count))
        .ok_or(ResolutionError::CountOverflow)?;
    work.consume_many(amount)
}

fn check_dependencies(
    document: &NormalizedIrDocument,
    retired: &BTreeMap<FactId, FactId>,
    include_graph_rows: bool,
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut check = |parents: &[FactRef]| {
        cancellation.check()?;
        charge(work, &[1, parents.len()])?;
        ensure_parent_dependencies(parents, retired)
    };
    let (occurrences, relations, provenance) = if include_graph_rows {
        (
            document.occurrences.as_slice(),
            document.relations.as_slice(),
            document.provenance.as_slice(),
        )
    } else {
        (&[][..], &[][..], &[][..])
    };
    let evidence = document
        .files
        .iter()
        .map(|row| &row.evidence)
        .chain(document.entities.iter().map(|row| &row.evidence))
        .chain(occurrences.iter().map(|row| &row.evidence))
        .chain(relations.iter().map(|row| &row.evidence))
        .chain(document.source_mappings.iter().map(|row| &row.evidence))
        .chain(document.coverage_records.iter().map(|row| &row.evidence))
        .chain(document.skipped_regions.iter().map(|row| &row.evidence))
        .chain(document.diagnostics.iter().map(|row| &row.evidence))
        .chain(document.extensions.iter().map(|row| &row.evidence));
    for row in evidence {
        check(&row.derivation)?;
    }
    for row in provenance {
        check(&row.derivation_parents)?;
    }
    Ok(())
}

fn ensure_parent_dependencies(
    parents: &[FactRef],
    retired: &BTreeMap<FactId, FactId>,
) -> Result<(), ResolutionError> {
    if contains_remapped_fact(parents, retired) {
        return Err(invalid());
    }
    Ok(())
}

fn target(symbols: &BTreeSet<SymbolId>) -> Result<OccurrenceTarget, ResolutionError> {
    match symbols.len() {
        1 => Ok(OccurrenceTarget::Resolved {
            symbol: *symbols.first().ok_or_else(invalid)?,
        }),
        2..=MAX_TARGETS => Ok(OccurrenceTarget::Candidates {
            symbols: symbols.iter().copied().collect(),
            total_count: u64::try_from(symbols.len())
                .map_err(|_| ResolutionError::CountOverflow)?,
            completeness: CoverageStatus::Complete,
        }),
        _ => Err(invalid()),
    }
}

fn pair(reference: &OccurrenceRecord, import_use: &OccurrenceRecord) -> bool {
    reference.role == OccurrenceRole::Reference
        && import_use.role == OccurrenceRole::ImportUse
        && reference.id != import_use.id
        && reference.target == import_use.target
        && reference.provenance == import_use.provenance
        && reference.enclosing.is_some()
        && reference.enclosing == import_use.enclosing
        && reference.syntactic_text_hash == import_use.syntactic_text_hash
        && reference.source == import_use.source
        && [reference, import_use].into_iter().all(|site| {
            is_site(site)
                && site.file == site.source.span().file()
                && site.repository == site.source.repository()
                && site.generation == site.source.generation()
                && site.evidence.source.as_ref() == Some(&site.source)
                && site.evidence.derivation.is_empty()
                && derive_occurrence_record_id(site).ok() == Some(site.id)
        })
}

fn edges(
    sites: [&OccurrenceRecord; 2],
    targets: &BTreeSet<SymbolId>,
    base_marker: Option<(&BTreeSet<SymbolId>, FactId)>,
) -> Result<Vec<RelationRecord>, ResolutionError> {
    let mut edges = Vec::new();
    for site in sites {
        for &target in targets {
            edges.push(edge(site, target, base_marker)?);
        }
    }
    edges.sort_unstable_by_key(|edge| edge.id);
    Ok(edges)
}

fn edge(
    site: &OccurrenceRecord,
    target: SymbolId,
    base_marker: Option<(&BTreeSet<SymbolId>, FactId)>,
) -> Result<RelationRecord, ResolutionError> {
    let mut edge = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: site.repository,
        generation: site.generation,
        subject: RelationEndpoint::Occurrence(site.id),
        predicate: RelationPredicate::RefersTo,
        object: RelationEndpoint::Entity(target),
        confidence: site.confidence,
        evidence_kind: EvidenceKind::Derived,
        provenance: site.provenance,
        evidence: FactEvidence {
            source: Some(site.source.clone()),
            derivation: base_marker
                .filter(|(base, _)| base.contains(&target))
                .map(|(_, provenance)| FactRef::Fact(provenance))
                .into_iter()
                .collect(),
        },
    };
    edge.id = derive_relation_record_id(&edge).map_err(ResolutionError::FactIdentity)?;
    Ok(edge)
}

fn retarget(
    mut site: OccurrenceRecord,
    target: &OccurrenceTarget,
    provenance: FactId,
) -> Result<OccurrenceRecord, ResolutionError> {
    site.target = target.clone();
    site.provenance = provenance;
    site.id = derive_occurrence_record_id(&site).map_err(ResolutionError::FactIdentity)?;
    Ok(site)
}

struct Rewrite {
    before: NormalizedIrDocument,
    after: NormalizedIrDocument,
}

#[derive(Default)]
struct RewriteOrdinals {
    occurrences: Vec<usize>,
    relations: Vec<usize>,
}

pub(super) struct RewrittenFactIds {
    pub(super) retired: BTreeSet<FactId>,
    pub(super) introduced: BTreeSet<FactId>,
    pub(super) usage: IrDocumentUsage,
}

impl Rewrite {
    fn new(document: &NormalizedIrDocument) -> Self {
        let empty = || {
            let mut value = NormalizedIrDocument::empty(document.repository, document.generation);
            value.version = document.version;
            value
        };
        Self {
            before: empty(),
            after: empty(),
        }
    }

    fn commit(
        self,
        document: &mut NormalizedIrDocument,
        limits: Option<(&IrLimits, Option<IrDocumentUsage>, ParentCustody)>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        let before = [
            self.before.occurrences.len(),
            self.before.relations.len(),
            self.before.provenance.len(),
        ];
        let fresh = limits.is_some();
        if fresh && before[2] != 0 {
            return Err(invalid());
        }
        charge(
            work,
            &[
                before[0],
                before[1],
                before[2],
                before[0],
                before[1],
                before[2],
                before[2],
                self.after.occurrences.len(),
                self.after.relations.len(),
                self.after.provenance.len(),
            ],
        )?;
        let mut sites: BTreeMap<_, _> = self
            .before
            .occurrences
            .iter()
            .zip(&self.after.occurrences)
            .map(|(old, new)| (old.id, (old, new)))
            .collect();
        let mut relations: BTreeMap<_, _> = self
            .before
            .relations
            .iter()
            .map(|edge| (edge.id, edge))
            .collect();
        let mut provenance: BTreeMap<_, _> = self
            .before
            .provenance
            .iter()
            .map(|row| (row.id, row))
            .collect();
        let retired: BTreeMap<_, _> = sites
            .keys()
            .chain(relations.keys())
            .chain(provenance.keys())
            .map(|id| (*id, *id))
            .collect();
        if sites.len() != self.before.occurrences.len()
            || sites.len() != self.after.occurrences.len()
            || relations.len() != self.before.relations.len()
            || provenance.len() != self.before.provenance.len()
            || retired.len() != sites.len() + relations.len() + provenance.len()
        {
            return Err(invalid());
        }
        let covered_provenance = if let Some((_, _, parents)) = &limits {
            parents.covers(document, &retired, work)?
        } else {
            false
        };
        let retired_provenance: BTreeSet<_> = provenance.keys().copied().collect();
        let added_site_ids: BTreeSet<_> = self.after.occurrences.iter().map(|row| row.id).collect();
        let added_edges: BTreeSet<_> = self.after.relations.iter().map(|row| row.id).collect();
        let added_provenance: BTreeSet<_> =
            self.after.provenance.iter().map(|row| row.id).collect();
        if added_site_ids.len() != self.after.occurrences.len()
            || added_edges.len() != self.after.relations.len()
            || added_provenance.len() != self.after.provenance.len()
        {
            return Err(invalid());
        }
        // Fresh custody already pays for each graph row. Check its exact
        // parents here and charge their visits without walking the rows again.
        let check_graph_parents = |parents: &[FactRef], work: &mut ResolutionWorkBudget| {
            if fresh {
                work.consume_many(parents.len())?;
                ensure_parent_dependencies(parents, &retired)?;
            }
            Ok::<_, ResolutionError>(())
        };
        let mut replacements = Vec::new();
        let mut new_subjects = BTreeMap::new();
        for (position, row) in document.occurrences.iter().enumerate() {
            cancellation.check()?;
            work.consume()?;
            check_graph_parents(&row.evidence.derivation, work)?;
            if let Some((old, new)) = sites.remove(&row.id) {
                if old != row {
                    return Err(invalid());
                }
                replacements.push((position, new));
                if fresh {
                    work.consume()?;
                    new_subjects.insert(row.id, RelationEndpoint::Occurrence(new.id));
                }
            } else if retired.contains_key(&row.id)
                || added_site_ids.contains(&row.id)
                || retired_provenance.contains(&row.provenance)
            {
                return Err(invalid());
            }
        }
        let (mut new_edges, mut edge_slots) = if fresh {
            let len = self.after.relations.len();
            charge(work, &[len, len])?;
            let by_endpoints: BTreeMap<_, _> = self
                .after
                .relations
                .iter()
                .enumerate()
                .map(|(offset, edge)| ((edge.subject, edge.object), offset))
                .collect();
            if by_endpoints.len() != len {
                return Err(invalid());
            }
            (by_endpoints, vec![None; len])
        } else {
            (BTreeMap::new(), Vec::new())
        };
        for (position, row) in document.relations.iter().enumerate() {
            cancellation.check()?;
            work.consume()?;
            check_graph_parents(&row.evidence.derivation, work)?;
            if let Some(old) = relations.remove(&row.id) {
                if old != row {
                    return Err(invalid());
                }
                if fresh {
                    work.consume()?;
                    let RelationEndpoint::Occurrence(subject) = row.subject else {
                        return Err(invalid());
                    };
                    let rewritten = new_subjects.get(&subject).ok_or_else(invalid)?;
                    let offset = new_edges
                        .remove(&(*rewritten, row.object))
                        .ok_or_else(invalid)?;
                    if self.after.relations[offset].evidence.derivation
                        != [FactRef::Fact(row.provenance)]
                    {
                        return Err(invalid());
                    }
                    edge_slots[offset] = Some(position);
                }
            } else if retired.contains_key(&row.id) || added_edges.contains(&row.id)
                || retired_provenance.contains(&row.provenance)
                || [row.subject, row.object].into_iter().any(|endpoint| {
                    matches!(endpoint, RelationEndpoint::Occurrence(id) if retired.contains_key(&id))
                })
            {
                return Err(invalid());
            }
        }
        for row in &document.provenance {
            cancellation.check()?;
            work.consume()?;
            if !covered_provenance {
                check_graph_parents(&row.derivation_parents, work)?;
            }
            if let Some(old) = provenance.remove(&row.id) {
                if old != row {
                    return Err(invalid());
                }
            } else if retired.contains_key(&row.id) || added_provenance.contains(&row.id) {
                return Err(invalid());
            }
        }
        if !sites.is_empty() || !relations.is_empty() || !provenance.is_empty() {
            return Err(invalid());
        }
        // Every surviving dependency keeps its exact fact identity. The two
        // owned edge types cite stable provenance, never a replaced fact ID.
        check_dependencies(document, &retired, !fresh, work, cancellation)?;
        check_dependencies(&self.after, &retired, true, work, cancellation)?;
        if !retired_provenance.is_empty() {
            let foreign = document
                .files
                .iter()
                .map(|row| row.provenance)
                .chain(document.entities.iter().map(|row| row.provenance))
                .chain(document.source_mappings.iter().map(|row| row.provenance))
                .chain(document.coverage_records.iter().map(|row| row.provenance))
                .chain(document.skipped_regions.iter().map(|row| row.provenance))
                .chain(document.diagnostics.iter().map(|row| row.provenance))
                .chain(document.extensions.iter().map(|row| row.provenance));
            for provenance in foreign {
                cancellation.check()?;
                work.consume()?;
                if retired_provenance.contains(&provenance) {
                    return Err(invalid());
                }
            }
        }
        if let Some((limits, usage, _)) = limits
            && self
                .projected_usage(document, limits, usage, work, cancellation)?
                .is_none()
        {
            return Ok(());
        }
        let retained_walks = if fresh {
            [0, 0]
        } else {
            [document.relations.len(), document.provenance.len()]
        };
        cancellation.check()?;
        // Prepay all writes before changing any row. Only invalidation scans
        // the retained vectors because it also removes owned rows.
        charge(
            work,
            &[
                replacements.len(),
                retained_walks[0],
                retained_walks[1],
                self.after.relations.len(),
                self.after.provenance.len(),
            ],
        )?;
        if fresh {
            let added = self
                .after
                .relations
                .len()
                .checked_sub(before[1])
                .ok_or_else(invalid)?;
            document
                .relations
                .try_reserve(added)
                .map_err(|_| ResolutionError::CountOverflow)?;
            document
                .provenance
                .try_reserve(self.after.provenance.len())
                .map_err(|_| ResolutionError::CountOverflow)?;
            cancellation.check()?;
        }
        for (position, row) in replacements {
            document.occurrences[position] = row.clone();
        }
        if fresh {
            for (row, position) in self.after.relations.into_iter().zip(edge_slots) {
                if let Some(position) = position {
                    document.relations[position] = row;
                } else {
                    document.relations.push(row);
                }
            }
        } else {
            document
                .relations
                .retain(|row| !retired.contains_key(&row.id));
            document
                .provenance
                .retain(|row| !retired_provenance.contains(&row.id));
            document.relations.extend(self.after.relations);
        }
        document.provenance.extend(self.after.provenance);
        Ok(())
    }

    fn projected_usage(
        &self,
        document: &NormalizedIrDocument,
        limits: &IrLimits,
        usage: Option<IrDocumentUsage>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Option<IrDocumentUsage>, ResolutionError> {
        let maximum = work.remaining() + work.consumed();
        let mut measure = |value| {
            IrDocumentUsage::measure_with_checkpoint(value, limits, || {
                cancellation.check().is_ok() && work.consume().is_ok()
            })
        };
        let usage_error = |error| {
            cancellation.check().err().map_or_else(
                || match error {
                    IrDocumentUsageError::Interrupted => ResolutionError::WorkLimit { maximum },
                    error => typescript_property::usage_error(error),
                },
                ResolutionError::from,
            )
        };
        let current = match usage {
            Some(usage) => usage,
            None => measure(document).map_err(usage_error)?,
        };
        let retained = current
            .checked_sub(measure(&self.before).map_err(usage_error)?)
            .map_err(usage_error)?;
        match measure(&self.after).and_then(|added| retained.checked_add(added, limits)) {
            Ok(next) => Ok(Some(next)),
            Err(IrDocumentUsageError::Validation(_)) => Ok(None),
            Err(error) => Err(usage_error(error)),
        }
    }

    // Application owns the document until final canonicalization. The same
    // canonical pass rejects surviving retirements, new ID collisions and
    // dangling edges or dependencies, including foreign parent domains.
    #[cfg(test)]
    fn commit_at_ordinals(
        self,
        document: &mut NormalizedIrDocument,
        ordinals: RewriteOrdinals,
        quotas: (&IrLimits, IrDocumentUsage),
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Option<RewrittenFactIds>, ResolutionError> {
        self.commit_sparse(document, ordinals, quotas, None, work, cancellation)
    }

    fn commit_sparse(
        self,
        document: &mut NormalizedIrDocument,
        ordinals: RewriteOrdinals,
        (limits, usage): (&IrLimits, IrDocumentUsage),
        direct: Option<&DirectRewrite<'_>>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Option<RewrittenFactIds>, ResolutionError> {
        if let Some(witness) = direct {
            witness.stage.set(DirectAugmentationStage::RewriteIdentity);
        }
        if !self.before.provenance.is_empty()
            || self.before.occurrences.len() != ordinals.occurrences.len()
            || self.before.occurrences.len() != self.after.occurrences.len()
            || self.before.relations.len() != ordinals.relations.len()
        {
            return Err(invalid());
        }
        let mut retired = BTreeSet::new();
        let mut introduced = BTreeSet::new();
        let mut subjects = BTreeMap::new();
        for ((old, new), &ordinal) in self
            .before
            .occurrences
            .iter()
            .zip(&self.after.occurrences)
            .zip(&ordinals.occurrences)
        {
            cancellation.check()?;
            charge(work, &[4])?;
            if document.occurrences.get(ordinal) != Some(old)
                || !retired.insert(old.id)
                || !introduced.insert(new.id)
            {
                return Err(invalid());
            }
            subjects.insert(
                RelationEndpoint::Occurrence(old.id),
                RelationEndpoint::Occurrence(new.id),
            );
        }
        let mut previous_edges = BTreeMap::new();
        for (old, &ordinal) in self.before.relations.iter().zip(&ordinals.relations) {
            cancellation.check()?;
            charge(work, &[4])?;
            let subject = *subjects.get(&old.subject).ok_or_else(invalid)?;
            if document.relations.get(ordinal) != Some(old)
                || !retired.insert(old.id)
                || previous_edges
                    .insert((subject, old.object), (ordinal, old.provenance))
                    .is_some()
            {
                return Err(invalid());
            }
        }
        let mut edge_slots = Vec::new();
        for edge in &self.after.relations {
            cancellation.check()?;
            charge(work, &[3])?;
            if !introduced.insert(edge.id) {
                return Err(invalid());
            }
            let previous = previous_edges.remove(&(edge.subject, edge.object));
            if let Some((_, provenance)) = previous {
                if edge.evidence.derivation != [FactRef::Fact(provenance)] {
                    return Err(invalid());
                }
            } else if !edge.evidence.derivation.is_empty() {
                return Err(invalid());
            }
            edge_slots.push(previous.map(|(ordinal, _)| ordinal));
        }
        for record in &self.after.provenance {
            cancellation.check()?;
            work.consume()?;
            if !introduced.insert(record.id) {
                return Err(invalid());
            }
        }
        charge(work, &[retired.len(), introduced.len()])?;
        if !previous_edges.is_empty() || !retired.is_disjoint(&introduced) {
            return Err(invalid());
        }
        if let Some(witness) = direct {
            witness
                .stage
                .set(DirectAugmentationStage::ParentDependencies);
            charge(
                work,
                &[
                    retired.len(),
                    introduced.len(),
                    retired.len(),
                    introduced.len(),
                ],
            )?;
            if !retired.is_subset(&witness.custody.safe)
                || witness.legacy.is_some_and(|legacy| {
                    !retired.is_disjoint(&legacy.retired)
                        || !retired.is_disjoint(&legacy.introduced)
                        || !introduced.is_disjoint(&legacy.retired)
                        || !introduced.is_disjoint(&legacy.introduced)
                })
            {
                return Ok(None);
            }
            // The mandatory census preceded the legacy append. Only its new provenance
            // can add parents. The legacy retarget copies occurrence evidence and its
            // edges cite only structural provenance, which is outside these retirements.
            let appended = document
                .provenance
                .get(witness.legacy_provenance_start..)
                .ok_or_else(invalid)?;
            for row in appended {
                cancellation.check()?;
                charge(work, &[1, row.derivation_parents.len()])?;
                if row
                    .derivation_parents
                    .iter()
                    .any(|parent| matches!(parent, FactRef::Fact(id) if retired.contains(id)))
                {
                    return Ok(None);
                }
            }
        }
        if let Some(witness) = direct {
            witness.stage.set(DirectAugmentationStage::ProjectedUsage);
        }
        let Some(usage) =
            self.projected_usage(document, limits, Some(usage), work, cancellation)?
        else {
            return Ok(None);
        };
        if let Some(witness) = direct {
            witness
                .stage
                .set(DirectAugmentationStage::FinalRewriteDebit);
        }
        // Canonicalization performs a collision probe, up to two adjacency
        // checks and a presence probe in each of the three rewritten domains.
        let introduced_checks = introduced
            .len()
            .checked_mul(12)
            .ok_or(ResolutionError::CountOverflow)?;
        charge(
            work,
            &[
                retired.len(),
                introduced_checks,
                self.after.occurrences.len(),
                self.after.relations.len(),
                self.after.provenance.len(),
            ],
        )?;
        let added_edges = self
            .after
            .relations
            .len()
            .checked_sub(self.before.relations.len())
            .ok_or_else(invalid)?;
        document
            .relations
            .try_reserve(added_edges)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document
            .provenance
            .try_reserve(self.after.provenance.len())
            .map_err(|_| ResolutionError::CountOverflow)?;
        cancellation.check()?;
        for (row, ordinal) in self.after.occurrences.into_iter().zip(ordinals.occurrences) {
            document.occurrences[ordinal] = row;
        }
        for (row, ordinal) in self.after.relations.into_iter().zip(edge_slots) {
            if let Some(ordinal) = ordinal {
                document.relations[ordinal] = row;
            } else {
                document.relations.push(row);
            }
        }
        document.provenance.extend(self.after.provenance);
        Ok(Some(RewrittenFactIds {
            retired,
            introduced,
            usage,
        }))
    }
}

/// Applies the complete admitted selection at its existing output priority.
/// An exhausted IR quota leaves every input pair and native edge untouched.
pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    (selection, package): (Selection, Option<&PackageRelations>),
    quotas: (&IrLimits, Option<IrDocumentUsage>, ParentCustody),
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<Option<RewrittenFactIds>, ResolutionError> {
    apply_selected_for(
        document,
        producer,
        context,
        (selection, package),
        quotas,
        (RULE, None),
        work,
        cancellation,
    )
}

pub(super) struct DirectRewrite<'a> {
    pub(super) census: &'a PackageRelations,
    pub(super) custody: &'a DirectParentCustody,
    pub(super) legacy: Option<&'a RewrittenFactIds>,
    pub(super) legacy_provenance_start: usize,
    pub(super) stage: &'a Cell<DirectAugmentationStage>,
}

pub(super) fn apply_direct_sparse(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    (selection, witnesses): (Selection, DirectRewrite<'_>),
    (limits, usage): (&IrLimits, IrDocumentUsage),
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<Option<RewrittenFactIds>, ResolutionError> {
    apply_selected_for(
        document,
        producer,
        context,
        (selection, Some(witnesses.census)),
        (limits, Some(usage), ParentCustody::default()),
        (DIRECT_RULE, Some(&witnesses)),
        work,
        cancellation,
    )
}

#[cfg(test)]
pub(super) fn apply_direct_augmentations(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    selection: Selection,
    (limits, usage): (&IrLimits, Option<IrDocumentUsage>),
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    apply_selected_for(
        document,
        producer,
        context,
        (selection, None),
        (limits, usage, ParentCustody::default()),
        (DIRECT_RULE, None),
        work,
        cancellation,
    )
    .map(|_| ())
}

#[expect(
    clippy::too_many_arguments,
    reason = "shares the exact application transaction between import rules"
)]
fn apply_selected_for(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    (selection, package): (Selection, Option<&PackageRelations>),
    quotas: (&IrLimits, Option<IrDocumentUsage>, ParentCustody),
    (rule_name, direct): (&'static str, Option<&DirectRewrite<'_>>),
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<Option<RewrittenFactIds>, ResolutionError> {
    if selection.proofs.is_empty() {
        return Ok(None);
    }
    if let Some(witness) = direct {
        witness.stage.set(DirectAugmentationStage::RewritePlan);
    }
    let (tier, build_context, compiler) = selection.compiler.ok_or_else(invalid)?;
    let mut rewrite = Rewrite::new(document);
    let mut ordinals = package
        .filter(|_| quotas.1.is_some())
        .map(|_| RewriteOrdinals::default());
    for proof in selection.proofs {
        cancellation.check()?;
        if let (Some(package), Some(retained)) = (package, &mut ordinals) {
            if let Some(witness) = direct {
                witness.stage.set(DirectAugmentationStage::SparseOrdinals);
            }
            if let Some(positions) = package.final_ordinals(document, &proof, work, cancellation)? {
                retained.occurrences.extend(positions.occurrences);
                retained.relations.extend(positions.native_edges);
            } else {
                ordinals = None;
            }
            if let Some(witness) = direct {
                witness.stage.set(DirectAugmentationStage::RewritePlan);
            }
        }
        let Proof {
            reference,
            import_use,
            native_edges,
            base,
            targets,
            statement,
            mut inputs,
            mut parents,
            applicable_programs,
        } = proof;
        let native = reference.provenance;
        charge(
            work,
            &[
                1,
                native_edges.len(),
                base.len(),
                targets.len(),
                targets.len(),
                inputs.len(),
                parents.len(),
                compiler.len(),
            ],
        )?;
        if !pair(&reference, &import_use)
            || reference.target != target(&base)?
            || !base.is_subset(&targets)
            || base.len() >= targets.len()
            || applicable_programs == 0
            || native_edges != edges([&reference, &import_use], &base, None)?
        {
            return Err(invalid());
        }
        let resolved = target(&targets)?;
        inputs.sort_unstable();
        inputs.dedup();
        parents.extend(compiler.iter().copied());
        parents.push(FactRef::Fact(native));
        parents.sort_unstable();
        parents.dedup();
        let mut scope = [0_u8; 34];
        scope[..32].copy_from_slice(build_context.digest().as_bytes());
        scope[32..].copy_from_slice(&applicable_programs.to_le_bytes());
        let mut rule = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: reference.repository,
            generation: reference.generation,
            producer_kind: ProducerKind::Rule,
            producer: producer.clone(),
            binary_digest: context.binary_digest(),
            frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
            language: "typescript".to_owned(),
            tier,
            build_context: BuildContextIdentity::new(content_hash(&scope)),
            input_sources: inputs,
            evidence_sources: vec![statement],
            derivation_parents: parents,
            rule: Some(rule_name.to_owned()),
        };
        rule.id = derive_provenance_record_id(&rule).map_err(ResolutionError::FactIdentity)?;
        let new_reference = retarget(reference.clone(), &resolved, rule.id)?;
        let new_use = retarget(import_use.clone(), &resolved, rule.id)?;
        rewrite.after.relations.extend(edges(
            [&new_reference, &new_use],
            &targets,
            Some((&base, native)),
        )?);
        rewrite.before.occurrences.extend([reference, import_use]);
        rewrite.before.relations.extend(native_edges);
        rewrite.after.occurrences.extend([new_reference, new_use]);
        rewrite.after.provenance.push(rule);
    }
    if let (Some(ordinals), (limits, Some(usage), _)) = (ordinals, &quotas) {
        rewrite.commit_sparse(
            document,
            ordinals,
            (limits, usage.clone()),
            direct,
            work,
            cancellation,
        )
    } else if let Some(witness) = direct {
        witness
            .stage
            .set(DirectAugmentationStage::SparseOrdinalsUnavailable);
        Ok(None)
    } else {
        rewrite.commit(document, Some(quotas), work, cancellation)?;
        Ok(None)
    }
}

/// Restores the exact native pair before selecting current compiler evidence.
/// Foreign dependencies or incomplete owned pairs fail before any mutation.
pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    charge(work, &[document.provenance.len()])?;
    let owned: BTreeMap<_, _> = document
        .provenance
        .iter()
        .filter(|row| owns(row))
        .map(|row| (row.id, row))
        .collect();
    if owned.is_empty() {
        return Ok(());
    }
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for site in &document.occurrences {
        cancellation.check()?;
        work.consume()?;
        if owned.contains_key(&site.provenance) {
            groups.entry(site.provenance).or_default().push(site);
        }
    }
    let mut related = BTreeMap::<_, Vec<_>>::new();
    for edge in &document.relations {
        cancellation.check()?;
        work.consume()?;
        if owned.contains_key(&edge.provenance) {
            related.entry(edge.provenance).or_default().push(edge);
        }
    }
    charge(work, &[document.files.len(), document.provenance.len()])?;
    let files: BTreeMap<_, _> = document.files.iter().map(|file| (file.id, file)).collect();
    let producers: BTreeMap<_, _> = document
        .provenance
        .iter()
        .map(|row| (row.id, row))
        .collect();
    let mut rewrite = Rewrite::new(document);
    for (id, rule) in owned {
        cancellation.check()?;
        charge(work, &[1, rule.derivation_parents.len()])?;
        let rows = groups.remove(&id).ok_or_else(invalid)?;
        let [first, second] = rows.as_slice() else {
            return Err(invalid());
        };
        let (reference, import_use) = if first.role == OccurrenceRole::Reference {
            (*first, *second)
        } else {
            (*second, *first)
        };
        let file = files.get(&reference.file).ok_or_else(invalid)?;
        let native = producers.get(&file.provenance).ok_or_else(invalid)?;
        let full = file.evidence.source.as_ref().ok_or_else(invalid)?;
        let [statement] = rule.evidence_sources.as_slice() else {
            return Err(invalid());
        };
        if !pair(reference, import_use)
            || rule.producer_kind != ProducerKind::Rule
            || rule.producer.name() != RESOLVER_PROVIDER_NAME
            || rule.language != "typescript"
            || rule.repository != reference.repository
            || rule.generation != reference.generation
            || derive_provenance_record_id(rule).ok() != Some(id)
            || !crate::typescript::package_globals::contains(statement, &reference.source)
            || file.language != "typescript"
            || full.content_hash() != file.content_hash
            || full.span().file() != file.id
            || full.span().start_byte() != 0
            || full.span().end_byte() != file.byte_length
            || !crate::typescript::package_globals::contains(full, &reference.source)
            || native.producer_kind != ProducerKind::Derivation
            || native.producer.name() != "rootlight-project-semantics"
            || native.frontend_version.as_deref() != Some("rootlight-project-structural-v1")
            || native.language != "typescript"
            || native.tier != AnalysisTier::TierB
            || native.repository != full.repository()
            || native.generation != full.generation()
            || native.rule.as_deref() != Some("rootlight.project-structural.v1")
            || native.input_sources.as_slice() != std::slice::from_ref(full)
            || native.evidence_sources.as_slice() != std::slice::from_ref(full)
            || !native.derivation_parents.is_empty()
            || derive_provenance_record_id(native).ok() != Some(native.id)
            || !rule.derivation_parents.contains(&FactRef::Fact(native.id))
        {
            return Err(invalid());
        }
        let OccurrenceTarget::Candidates { symbols, .. } = &reference.target else {
            return Err(invalid());
        };
        let targets: BTreeSet<_> = symbols.iter().copied().collect();
        if reference.target != target(&targets)? {
            return Err(invalid());
        }
        let mut base = BTreeSet::new();
        let mut old = related.remove(&id).ok_or_else(invalid)?;
        charge(work, &[old.len(), targets.len(), targets.len()])?;
        for edge in &old {
            if edge.evidence.derivation == [FactRef::Fact(native.id)] {
                let RelationEndpoint::Entity(symbol) = edge.object else {
                    return Err(invalid());
                };
                base.insert(symbol);
            }
        }
        old.sort_unstable_by_key(|edge| edge.id);
        let expected = edges([reference, import_use], &targets, Some((&base, native.id)))?;
        if base.is_empty()
            || base.len() >= targets.len()
            || !base.is_subset(&targets)
            || !old.iter().copied().eq(&expected)
        {
            return Err(invalid());
        }
        let original = target(&base)?;
        let restored_reference = retarget(reference.clone(), &original, native.id)?;
        let restored_use = retarget(import_use.clone(), &original, native.id)?;
        rewrite
            .after
            .relations
            .extend(edges([&restored_reference, &restored_use], &base, None)?);
        rewrite
            .before
            .occurrences
            .extend([reference.clone(), import_use.clone()]);
        rewrite.before.relations.extend(expected);
        rewrite.before.provenance.push(rule.clone());
        rewrite
            .after
            .occurrences
            .extend([restored_reference, restored_use]);
    }
    rewrite.commit(document, None, work, cancellation)
}

#[cfg(test)]
#[path = "typescript_aliased_imports_tests.rs"]
mod tests;
