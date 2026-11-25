//! Selects an exact configured declaration set for both authored import-name roles.
//! The plan owns native rows and edges so application can recheck the complete
//! replacement and restore the structural base pair without changing entities.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_cancel::Cancellation;
use rootlight_ids::{FactId, SymbolId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, ContainerRef, CoverageStatus, EntityKind, EntityRecord,
    EvidenceKind, FactRef, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerKind, RelationEndpoint, RelationPredicate, RelationRecord, SourceRef,
    SourceSpan, derive_occurrence_record_id, derive_provenance_record_id,
    derive_relation_record_id,
};
use serde_json::Value;

use super::package_globals::contains;
use super::umd::{
    Declaration, Range, current, declaration_geometry, exact, own_definition, physical, range,
    trivia, unique,
};
use super::{SelectionFrame, SourceOccurrences, compiler, program};
use crate::{ResolutionError, engine::ResolutionWorkBudget};

const FIELD: &str = "aliased_import_bindings";
const DIRECT_FIELD: &str = "unaliased_augmented_import_bindings";
const PROJECT: &str = "/__rootlight_project__/";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingShape {
    Alias,
    DirectAugmentation,
}

impl BindingShape {
    const fn field(self) -> &'static str {
        match self {
            Self::Alias => FIELD,
            Self::DirectAugmentation => DIRECT_FIELD,
        }
    }
}
const MAX_ROWS: usize = 4096;
const MAX_DECLARATIONS: usize = 64;
const MAX_AUGMENTATION_SPECIFIER_BYTES: usize = 256;
const MAX_PACKAGE_CENSUS_WORK: usize = MAX_ROWS * 2 * MAX_DECLARATIONS;
const MAX_DIRECT_CENSUS_WORK: usize = 16_384;
const DIRECT_WATCH_WORDS: usize = 256;
const DECLARATION_PREFIXES: &[&str] = &[
    "",
    "export",
    "declare",
    "export declare",
    "export default",
    "export abstract",
    "export async",
    "async",
    "const",
    "export const",
];
pub(crate) const SYNTAX: &str = "typescript.import_name.reference";

/// An exact compiler selection paired with both complete native graph bundles.
pub(crate) struct Proof {
    pub(crate) reference: OccurrenceRecord,
    pub(crate) import_use: OccurrenceRecord,
    pub(crate) native_edges: Vec<RelationRecord>,
    pub(crate) base: BTreeSet<SymbolId>,
    pub(crate) targets: BTreeSet<SymbolId>,
    pub(crate) statement: SourceRef,
    pub(crate) inputs: Vec<SourceRef>,
    pub(crate) parents: Vec<FactRef>,
    pub(crate) applicable_programs: u16,
}

/// The capture provenance is shared by all admitted replacements.
#[derive(Default)]
pub(crate) struct Selection {
    pub(crate) proofs: Vec<Proof>,
    pub(crate) compiler: Option<(AnalysisTier, BuildContextIdentity, Vec<FactRef>)>,
    pub(crate) has_direct_rows: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct Target<'a> {
    path: &'a str,
    kind: EntityKind,
    geometry: Declaration,
}

#[derive(Clone, PartialEq, Eq)]
struct Observation<'a> {
    importer: &'a str,
    statement: Range,
    literal: Range,
    specifier: Range,
    imported: Range,
    local: Range,
    imported_name: &'a str,
    local_name: &'a str,
    module: &'a str,
    physical_module: &'a str,
    type_only: bool,
    declarations: Vec<Target<'a>>,
}

type ImportKey<'a> = (&'a str, usize, usize, usize, usize);
type SiteKey = (SourceSpan, OccurrenceRole);
type Sites<'a> = BTreeMap<SiteKey, Option<&'a OccurrenceRecord>>;
type Edges<'a> = BTreeMap<FactId, Option<Vec<&'a RelationRecord>>>;

/// Sparse alias incidence from the exact final rows of a successful package remap.
#[derive(Default)]
pub(crate) struct PackageRelations {
    edges: BTreeMap<FactId, Option<Vec<(usize, FactId)>>>,
    frame: Option<(usize, usize)>,
    occurrences: BTreeMap<SiteKey, Vec<(usize, FactId)>>,
    occurrence_file_prefixes: [u64; 4],
    direct_occurrence_buckets: Option<Box<[u64; DIRECT_WATCH_WORDS]>>,
    occurrence_frame: Option<(usize, usize)>,
    occurrence_work: usize,
    work: usize,
    exhausted: bool,
    bounded_direct: bool,
    native_producers: BTreeSet<FactId>,
}

type RelationRows = Option<Vec<(usize, FactId)>>;

/// One endpoint lookup serves both proof families during the mandatory relation remap.
pub(crate) struct SharedRelationWatches(BTreeMap<FactId, (BindingShape, RelationRows)>);

impl SharedRelationWatches {
    pub(crate) fn prepare(
        legacy: &mut PackageRelations,
        direct: &mut PackageRelations,
    ) -> Option<Self> {
        // Duplicate raw sites belong to the legacy observer until shape selection
        // proves distinct custody. Refuse the optional lease before taking either map.
        let steps = legacy
            .edges
            .len()
            .checked_add(direct.edges.len().checked_mul(2)?)?
            .checked_mul(2)?;
        if !direct.charge_occurrence(steps)
            || direct.edges.is_empty()
            || direct.edges.keys().any(|id| legacy.edges.contains_key(id))
        {
            return None;
        }
        let rows = std::mem::take(&mut legacy.edges)
            .into_iter()
            .map(|(id, rows)| (id, (BindingShape::Alias, rows)))
            .chain(
                std::mem::take(&mut direct.edges)
                    .into_iter()
                    .map(|(id, rows)| (id, (BindingShape::DirectAugmentation, rows))),
            )
            .collect();
        Some(Self(rows))
    }

    pub(crate) fn observe(
        &mut self,
        ordinal: usize,
        edge: &RelationRecord,
        legacy: &mut PackageRelations,
        direct: &mut PackageRelations,
    ) {
        let mut legacy_hit = false;
        let mut direct_hit = false;
        for (endpoint, incoming) in [(edge.object, true), (edge.subject, false)] {
            let RelationEndpoint::Occurrence(id) = endpoint else {
                continue;
            };
            let Some((shape, rows)) = self.0.get_mut(&id) else {
                continue;
            };
            match shape {
                BindingShape::Alias if !legacy.exhausted => legacy_hit = true,
                BindingShape::DirectAugmentation
                    if !direct.exhausted && !direct.direct_limit_reached() =>
                {
                    direct_hit = true
                }
                _ => continue,
            }
            if incoming
                || edge.predicate != RelationPredicate::RefersTo
                || !matches!(edge.object, RelationEndpoint::Entity(_))
            {
                *rows = None;
            } else if let Some(related) = rows {
                if related.len() == MAX_DECLARATIONS {
                    *rows = None;
                } else {
                    related.push((ordinal, edge.id));
                }
            }
        }
        if legacy_hit {
            legacy.charge(1);
        }
        if direct_hit {
            direct.charge(1);
        }
    }

    pub(crate) fn restore(self, legacy: &mut PackageRelations, direct: &mut PackageRelations) {
        for (id, (shape, rows)) in self.0 {
            match shape {
                BindingShape::Alias => &mut legacy.edges,
                BindingShape::DirectAugmentation => &mut direct.edges,
            }
            .insert(id, rows);
        }
    }
}

/// Exact native row positions in an unchanged package document.
pub(crate) struct AliasOrdinals {
    /// The reference and import use, in that order.
    pub(crate) occurrences: [usize; 2],
    /// One relation position per entry in the proof's sorted native edge list.
    pub(crate) native_edges: Vec<usize>,
}

impl PackageRelations {
    /// Derives conservative span keys from the already admitted compiler capture.
    #[cfg(test)]
    pub(super) fn prepare_occurrence_watches(
        &mut self,
        document: &NormalizedIrDocument,
        json: &compiler::CaptureJson,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        self.prepare_watches_with_direct(document, json, cancellation)
            .map(|_| ())
    }

    pub(super) fn prepare_watches_with_direct(
        &mut self,
        document: &NormalizedIrDocument,
        json: &compiler::CaptureJson,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, ResolutionError> {
        let input_work = document
            .files
            .len()
            .checked_mul(3)
            .ok_or(ResolutionError::CountOverflow)?;
        if !self.charge_occurrence(input_work) {
            return Ok(None);
        }
        cancellation.check()?;
        let files = document.files.iter().map(|file| (file.id, file)).collect();
        let Some(inputs) = program::inputs(&json.request, &files) else {
            return Ok(None);
        };
        self.add_watches(json, &files, &inputs, BindingShape::Alias, cancellation)?;
        if !has_rows_for(json, BindingShape::DirectAugmentation) {
            return Ok(None);
        }
        // The old fallback watches all import roles only when alias rows could exist.
        self.exhausted |= !has_rows_for(json, BindingShape::Alias);
        let mut direct = Self {
            bounded_direct: true,
            ..Self::default()
        };
        direct.add_watches(
            json,
            &files,
            &inputs,
            BindingShape::DirectAugmentation,
            cancellation,
        )?;
        Ok((!direct.occurrences.is_empty()).then_some(direct))
    }

    fn add_watches(
        &mut self,
        json: &compiler::CaptureJson,
        files: &BTreeMap<rootlight_ids::FileId, &rootlight_ir::FileRecord>,
        inputs: &BTreeMap<String, (&str, rootlight_ids::FileId)>,
        shape: BindingShape,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        let span = |path, geometry| {
            let (_, id) = inputs.get(path)?;
            if files.get(id)?.encoding != "utf-8" {
                return None;
            }
            physical(geometry, path, inputs, files).map(|source| source.span())
        };
        let Some(programs) = json.response["programs"]
            .as_array()
            .filter(|programs| programs.len() <= 16)
        else {
            return Ok(());
        };
        let mut wanted = BTreeMap::new();
        let mut rows = 0usize;
        for program in programs {
            cancellation.check()?;
            if !self.charge_occurrence(1) {
                return Ok(());
            }
            let Some(section) = program.get(shape.field()) else {
                continue;
            };
            let Some(values) = section.as_array() else {
                return Ok(());
            };
            rows = rows
                .checked_add(values.len())
                .ok_or(ResolutionError::CountOverflow)?;
            if rows > MAX_ROWS {
                return Ok(());
            }
            for value in values {
                cancellation.check()?;
                if !self.charge_occurrence(1) {
                    return Ok(());
                }
                let Some(declarations) = value["declarations"]
                    .as_array()
                    .filter(|decls| decls.len() <= MAX_DECLARATIONS)
                else {
                    return Ok(());
                };
                if !self.charge_occurrence(2 + declarations.len()) {
                    return Ok(());
                }
                let Some(row) = observation_for(value, shape) else {
                    return Ok(());
                };
                let (Some(imported), Some(local)) = (
                    span(row.importer, row.imported),
                    span(row.importer, row.local),
                ) else {
                    return Ok(());
                };
                wanted.extend(
                    [
                        (imported, OccurrenceRole::Reference),
                        (imported, OccurrenceRole::ImportUse),
                        (local, OccurrenceRole::Definition),
                    ]
                    .map(|key| (key, Vec::new())),
                );
                for declaration in row.declarations {
                    let Some(name) = span(declaration.path, declaration.geometry.name) else {
                        return Ok(());
                    };
                    wanted
                        .entry((name, OccurrenceRole::Definition))
                        .or_default();
                }
            }
        }
        let watch_work = if self.bounded_direct {
            wanted.len().saturating_mul(2)
        } else {
            wanted.len()
        };
        if self.charge_occurrence(watch_work) {
            for &(span, role) in wanted.keys() {
                self.mark_occurrence_watch(span, role);
                if self.bounded_direct {
                    let Some(file) = files.get(&span.file()) else {
                        return Ok(());
                    };
                    self.native_producers.insert(file.provenance);
                }
            }
            self.occurrences = wanted;
        }
        Ok(())
    }

    fn mark_occurrence_watch(&mut self, span: SourceSpan, role: OccurrenceRole) {
        if self.bounded_direct {
            let (slot, bit) = direct_watch_bucket(span, role);
            self.direct_occurrence_buckets
                .get_or_insert_with(|| Box::new([0; DIRECT_WATCH_WORDS]))[slot] |= bit;
        } else {
            let (slot, bit) = file_prefix(span.file());
            self.occurrence_file_prefixes[slot] |= bit;
        }
    }

    fn may_watch_occurrence(&self, span: SourceSpan, role: OccurrenceRole) -> bool {
        if let Some(buckets) = &self.direct_occurrence_buckets {
            let (slot, bit) = direct_watch_bucket(span, role);
            buckets[slot] & bit != 0
        } else {
            let (slot, bit) = file_prefix(span.file());
            self.occurrence_file_prefixes[slot] & bit != 0
        }
    }

    pub(crate) fn observe_occurrence(&mut self, ordinal: usize, site: &OccurrenceRecord) -> bool {
        let mut potential_native_alias = false;
        let watches_occurrences = !self.occurrences.is_empty();
        if watches_occurrences
            && !self.direct_limit_reached()
            && self.occurrence_work < MAX_PACKAGE_CENSUS_WORK
            && matches!(
                site.role,
                OccurrenceRole::Definition | OccurrenceRole::Reference | OccurrenceRole::ImportUse
            )
        {
            let span = site.source.span();
            // The mandatory walk already has this row. A bucket hit still
            // requires a charged exact lookup, including for foreign syntax.
            if self.may_watch_occurrence(span, site.role)
                && self.charge_occurrence(1)
                && let Some(rows) = self.occurrences.get_mut(&(span, site.role))
            {
                rows.push((ordinal, site.id));
                self.charge_occurrence(1);
                potential_native_alias = is_site(site);
            }
        }
        let record_incidence = if watches_occurrences {
            potential_native_alias
        } else {
            is_site(site)
        };
        if !self.exhausted && record_incidence {
            self.charge(1);
            if !self.exhausted && self.edges.len() < MAX_ROWS * 2 {
                self.edges
                    .entry(site.id)
                    .or_insert_with(|| Some(Vec::new()));
            } else {
                self.exhausted = true;
            }
        }
        potential_native_alias
    }

    pub(crate) fn observe_relation(&mut self, ordinal: usize, edge: &RelationRecord) {
        if !self.exhausted
            && !self.direct_limit_reached()
            && observe_incidence(&mut self.edges, edge, || (ordinal, edge.id))
        {
            self.charge(1);
        }
    }

    fn charge(&mut self, amount: usize) {
        self.work += amount;
        self.exhausted = self.work >= MAX_PACKAGE_CENSUS_WORK || self.direct_limit_reached();
    }

    fn charge_occurrence(&mut self, amount: usize) -> bool {
        self.occurrence_work = self.occurrence_work.saturating_add(amount);
        self.occurrence_work < MAX_PACKAGE_CENSUS_WORK && !self.direct_limit_reached()
    }

    fn direct_limit_reached(&self) -> bool {
        self.bounded_direct && self.work() >= MAX_DIRECT_CENSUS_WORK
    }

    pub(crate) fn seal(&mut self, document: &NormalizedIrDocument) {
        // The publishing caller passes this to alias selection before any
        // subsequent mutation. Individual ordinal/ID pins are rechecked there.
        let sparse_complete = !self.occurrences.is_empty()
            && self.occurrence_work < MAX_PACKAGE_CENSUS_WORK
            && !self.direct_limit_reached();
        self.frame = (!self.exhausted
            && !self.edges.is_empty()
            && (self.occurrences.is_empty() || sparse_complete))
            .then_some((
                document.relations.as_ptr() as usize,
                document.relations.len(),
            ));
        self.occurrence_frame = sparse_complete.then_some((
            document.occurrences.as_ptr() as usize,
            document.occurrences.len(),
        ));
    }

    /// Pins the complete native bundle against both sealed package frames.
    ///
    /// The caller must still own the document before any occurrence or relation edit.
    pub(crate) fn final_ordinals(
        &self,
        document: &NormalizedIrDocument,
        proof: &Proof,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<Option<AliasOrdinals>, ResolutionError> {
        cancellation.check()?;
        if !self.matches_occurrences(document)
            || !self.matches(document)
            || proof.reference.source != proof.import_use.source
            || !(2..=MAX_DECLARATIONS * 2).contains(&proof.native_edges.len())
        {
            return Ok(None);
        }
        work.consume_many(proof.native_edges.len())?;
        if !proof
            .native_edges
            .is_sorted_by(|left, right| left.id < right.id)
        {
            return Ok(None);
        }
        let mut occurrences = [0; 2];
        let mut native_edges = vec![None; proof.native_edges.len()];
        for ((site, role), slot) in [
            (&proof.reference, OccurrenceRole::Reference),
            (&proof.import_use, OccurrenceRole::ImportUse),
        ]
        .into_iter()
        .zip(&mut occurrences)
        {
            cancellation.check()?;
            work.consume()?;
            if site.role != role || !is_site(site) {
                return Ok(None);
            }
            let Some(&[(ordinal, id)]) = self
                .occurrences
                .get(&(site.source.span(), role))
                .map(Vec::as_slice)
            else {
                return Ok(None);
            };
            if id != site.id || document.occurrences.get(ordinal) != Some(site) {
                return Ok(None);
            }
            *slot = ordinal;
            work.consume()?;
            let Some(Some(related)) = self.edges.get(&id) else {
                return Ok(None);
            };
            if related.is_empty() {
                return Ok(None);
            }
            for &(ordinal, edge_id) in related {
                cancellation.check()?;
                work.consume()?;
                let Ok(index) = proof
                    .native_edges
                    .binary_search_by_key(&edge_id, |edge| edge.id)
                else {
                    return Ok(None);
                };
                let expected = &proof.native_edges[index];
                if expected.subject != RelationEndpoint::Occurrence(id)
                    || document.relations.get(ordinal) != Some(expected)
                    || native_edges[index].replace(ordinal).is_some()
                {
                    return Ok(None);
                }
            }
        }
        Ok(native_edges
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .map(|native_edges| AliasOrdinals {
                occurrences,
                native_edges,
            }))
    }

    #[cfg(test)]
    pub(crate) fn watch_direct_test_sites(
        sites: impl IntoIterator<Item = (SourceSpan, OccurrenceRole)>,
    ) -> Self {
        let mut watched = Self {
            bounded_direct: true,
            ..Self::default()
        };
        for (span, role) in sites {
            watched.mark_occurrence_watch(span, role);
            watched.occurrences.insert((span, role), Vec::new());
        }
        watched
    }

    pub(crate) fn native_producers(&self) -> &BTreeSet<FactId> {
        &self.native_producers
    }

    pub(crate) fn import_parent_sites(
        &self,
    ) -> impl Iterator<Item = (SourceSpan, OccurrenceRole)> + '_ {
        self.occurrences.keys().copied().filter(|&(_, role)| {
            matches!(role, OccurrenceRole::Reference | OccurrenceRole::ImportUse)
        })
    }

    pub(crate) fn ready(&self, document: &NormalizedIrDocument) -> bool {
        self.matches(document) && self.matches_occurrences(document)
    }

    pub(crate) fn work(&self) -> usize {
        self.work.saturating_add(self.occurrence_work)
    }

    pub(super) fn matches(&self, document: &NormalizedIrDocument) -> bool {
        self.frame
            == Some((
                document.relations.as_ptr() as usize,
                document.relations.len(),
            ))
    }

    pub(super) fn matches_occurrences(&self, document: &NormalizedIrDocument) -> bool {
        self.occurrence_frame
            == Some((
                document.occurrences.as_ptr() as usize,
                document.occurrences.len(),
            ))
    }
}

fn file_prefix(file: rootlight_ids::FileId) -> (usize, u64) {
    let prefix = usize::from(file.as_bytes()[0]);
    (prefix / 64, 1 << (prefix % 64))
}

fn direct_watch_bucket(span: SourceSpan, role: OccurrenceRole) -> (usize, u64) {
    let file = span.file();
    let [low, high, ..] = file.as_bytes();
    let seed = u64::from(u16::from_le_bytes([*low, *high]));
    let start = span.start_byte().wrapping_mul(0x9e37_79b1);
    let end = span.end_byte().wrapping_mul(0x85eb_ca6b);
    let [low, high, ..] = (seed ^ start ^ end ^ role as u64).to_le_bytes();
    let bucket = usize::from(u16::from_le_bytes([low, high])) % (DIRECT_WATCH_WORDS * 64);
    (bucket / 64, 1 << (bucket % 64))
}

/// Work already reserved by the caller and still available to receive watch hooks.
#[derive(Clone, Copy, Default)]
pub(super) struct SharedScans {
    pub(super) occurrences: bool,
    pub(super) relations: bool,
}

/// Exact physical keys admitted by the current compiler frame.
#[derive(Default)]
pub(super) struct Watched<'a> {
    admitted: BTreeMap<SourceSpan, Admitted<'a>>,
    wanted: BTreeSet<SiteKey>,
}

/// Sparse witnesses collected by the existing scans or separately reserved scans.
pub(super) struct Census<'watch, 'doc> {
    wanted: &'watch BTreeSet<SiteKey>,
    sites: Sites<'doc>,
    edges: Edges<'doc>,
}

impl Watched<'_> {
    pub(super) fn is_empty(&self) -> bool {
        self.admitted.is_empty()
    }

    pub(super) fn census<'watch, 'doc>(&'watch self) -> Census<'watch, 'doc> {
        Census {
            wanted: &self.wanted,
            sites: BTreeMap::new(),
            edges: BTreeMap::new(),
        }
    }

    fn reserve_augmentation_routes(
        &self,
        work: &mut ResolutionWorkBudget,
    ) -> Result<(), ResolutionError> {
        for (row, _, _) in self.admitted.values() {
            for target in &row.declarations {
                if target.path != row.physical_module {
                    // Native proof checks the namespace route once for each
                    // admitted site, after the Programs agree on its target.
                    work.consume_many(MAX_AUGMENTATION_SPECIFIER_BYTES + target.path.len() + 6)?;
                }
            }
        }
        Ok(())
    }
}

impl<'doc> Census<'_, 'doc> {
    fn read_package_occurrences(
        &mut self,
        document: &'doc NormalizedIrDocument,
        package: &PackageRelations,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<bool, ResolutionError> {
        let mut exact = Census {
            wanted: self.wanted,
            sites: BTreeMap::new(),
            edges: BTreeMap::new(),
        };
        for &key in self.wanted {
            cancellation.check()?;
            work.consume()?;
            let Some(rows) = package.occurrences.get(&key) else {
                return Ok(false);
            };
            for &(ordinal, id) in rows {
                cancellation.check()?;
                work.consume()?;
                let Some(site) = document.occurrences.get(ordinal) else {
                    return Ok(false);
                };
                if site.id != id || (site.source.span(), site.role) != key {
                    return Ok(false);
                }
                exact.observe_occurrence(site);
            }
        }
        self.sites = exact.sites;
        self.edges = exact.edges;
        Ok(true)
    }

    fn read_occurrences(
        &mut self,
        document: &'doc NormalizedIrDocument,
        package: Option<&PackageRelations>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if let Some(package) = package.filter(|package| package.matches_occurrences(document)) {
            if self.read_package_occurrences(document, package, work, cancellation)? {
                return Ok(());
            }
            work.consume_many(document.occurrences.len())?;
        }
        self.scan_occurrences(document, cancellation)
    }

    pub(super) fn read_shared_occurrences(
        &mut self,
        source: &SourceOccurrences,
        document: &'doc NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        source.check_frame(&document.occurrences)?;
        for &key in self.wanted {
            cancellation.check()?;
            if let Some(site) = source.aliased_import_site(key, &document.occurrences) {
                self.observe_occurrence(site);
            }
        }
        Ok(())
    }

    pub(super) fn observe_occurrence(&mut self, site: &'doc OccurrenceRecord) {
        let key = (site.source.span(), site.role);
        if self.wanted.contains(&key) {
            unique(&mut self.sites, key, site);
            if is_site(site) {
                self.edges
                    .entry(site.id)
                    .or_insert_with(|| Some(Vec::new()));
            }
        }
    }

    pub(super) fn observe_relation(&mut self, edge: &'doc RelationRecord) {
        observe_incidence(&mut self.edges, edge, || edge);
    }

    fn read_package_relations(
        &mut self,
        document: &'doc NormalizedIrDocument,
        package: &PackageRelations,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<bool, ResolutionError> {
        let mut exact = BTreeMap::new();
        for &site in self.edges.keys() {
            cancellation.check()?;
            work.consume()?;
            let Some(related) = package.edges.get(&site) else {
                return Ok(false);
            };
            let mut rows = None;
            if let Some(related) = related {
                let mut current = Vec::new();
                for &(ordinal, id) in related {
                    cancellation.check()?;
                    work.consume()?;
                    let Some(edge) = document.relations.get(ordinal) else {
                        return Ok(false);
                    };
                    if edge.id != id || edge.subject != RelationEndpoint::Occurrence(site) {
                        return Ok(false);
                    }
                    current.push(edge);
                }
                rows = Some(current);
            }
            exact.insert(site, rows);
        }
        self.edges = exact;
        Ok(true)
    }

    fn read_relations(
        &mut self,
        document: &'doc NormalizedIrDocument,
        package: Option<&PackageRelations>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if let Some(package) = package.filter(|package| package.matches(document)) {
            if self.read_package_relations(document, package, work, cancellation)? {
                return Ok(());
            }
            work.consume_many(document.relations.len())?;
        }
        self.scan_relations(document, cancellation)
    }

    pub(super) fn scan_occurrences(
        &mut self,
        document: &'doc NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if !self.wanted.is_empty() {
            for site in &document.occurrences {
                cancellation.check()?;
                self.observe_occurrence(site);
            }
        }
        Ok(())
    }

    pub(super) fn scan_relations(
        &mut self,
        document: &'doc NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if !self.edges.is_empty() {
            for edge in &document.relations {
                cancellation.check()?;
                self.observe_relation(edge);
            }
        }
        Ok(())
    }
}

fn observe_incidence<T>(
    edges: &mut BTreeMap<FactId, Option<Vec<T>>>,
    edge: &RelationRecord,
    row: impl FnOnce() -> T,
) -> bool {
    // Incoming or foreign edges prevent the replacement. They need no stored row.
    let mut watched = false;
    if let RelationEndpoint::Occurrence(id) = edge.object
        && let Some(related) = edges.get_mut(&id)
    {
        *related = None;
        watched = true;
    }
    if let RelationEndpoint::Occurrence(id) = edge.subject
        && let Some(related) = edges.get_mut(&id)
    {
        watched = true;
        if let Some(rows) = related {
            if edge.predicate == RelationPredicate::RefersTo
                && matches!(edge.object, RelationEndpoint::Entity(_))
                && rows.len() < MAX_DECLARATIONS
            {
                rows.push(row());
            } else {
                *related = None;
            }
        }
    }
    watched
}

#[cfg(test)]
pub(crate) fn assert_package_relations_match_scan(
    document: &mut NormalizedIrDocument,
    package: &PackageRelations,
    cancellation: &Cancellation,
) {
    let wanted = Watched {
        wanted: document
            .occurrences
            .iter()
            .filter(|site| is_site(site))
            .map(|site| (site.source.span(), site.role))
            .collect(),
        ..Watched::default()
    };
    {
        assert!(package.matches(document));
        let mut sparse = wanted.census();
        sparse.scan_occurrences(document, cancellation).unwrap();
        let mut full = wanted.census();
        full.scan_occurrences(document, cancellation).unwrap();
        full.scan_relations(document, cancellation).unwrap();
        let mut work = ResolutionWorkBudget::new(100);
        assert!(
            sparse
                .read_package_relations(document, package, &mut work, cancellation)
                .unwrap()
        );
        assert_eq!(sparse.edges, full.edges);
        assert_eq!(work.consumed(), 4);
        assert_eq!(package.work(), 4);
        assert_eq!(
            document.relations.len() - (work.consumed() + package.work()),
            13
        );
    }
    document.relations.swap(0, 1);
    let mut stale = wanted.census();
    stale.scan_occurrences(document, cancellation).unwrap();
    let mut work = ResolutionWorkBudget::new(100);
    stale
        .read_relations(document, Some(package), &mut work, cancellation)
        .unwrap();
    let mut full = wanted.census();
    full.scan_occurrences(document, cancellation).unwrap();
    full.scan_relations(document, cancellation).unwrap();
    assert_eq!(stale.edges, full.edges);
    assert!(work.consumed() > document.relations.len());
}

/// Identifies native roles for the existing configured-family activation census.
pub(crate) fn is_site(occurrence: &OccurrenceRecord) -> bool {
    occurrence.syntax_kind == SYNTAX
        && matches!(
            occurrence.role,
            OccurrenceRole::Reference | OccurrenceRole::ImportUse
        )
}

pub(super) fn has_rows(json: &compiler::CaptureJson) -> bool {
    has_rows_for(json, BindingShape::Alias) || has_rows_for(json, BindingShape::DirectAugmentation)
}

pub(super) fn has_rows_for(json: &compiler::CaptureJson, shape: BindingShape) -> bool {
    json.response["programs"]
        .as_array()
        .filter(|programs| programs.len() <= 16)
        .is_some_and(|programs| {
            programs.iter().any(|program| {
                program[shape.field()]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
            })
        })
}

/// Pays for the late estimator's visits before it inspects row contents.
pub(super) fn reserve_late_work(
    document: &NormalizedIrDocument,
    json: &compiler::CaptureJson,
    shared: SharedScans,
    shape: BindingShape,
    work: &mut crate::engine::ResolutionWorkBudget,
) -> Result<bool, ResolutionError> {
    let Some(programs) = json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)
    else {
        return Ok(false);
    };
    work.consume_many(programs.len())?;
    work.consume_many(document.files.len())?;
    if shape == BindingShape::DirectAugmentation {
        let combined = programs.iter().try_fold(0_usize, |sum, program| {
            [FIELD, DIRECT_FIELD]
                .into_iter()
                .try_fold(sum, |sum, field| {
                    let count = match program.get(field) {
                        Some(section) => section.as_array()?.len(),
                        None => 0,
                    };
                    sum.checked_add(count).filter(|total| *total <= MAX_ROWS)
                })
        });
        if combined.is_none() {
            return Ok(false);
        }
    }
    for program in programs {
        if let Some(rows) = program[shape.field()]
            .as_array()
            .filter(|rows| !rows.is_empty())
        {
            work.consume_many(rows.len())?;
            if let Some(imports) = program["imports"].as_array() {
                work.consume_many(imports.len())?;
            }
            for row in rows {
                if let Some(declarations) = row["declarations"].as_array() {
                    work.consume_many(declarations.len().min(MAX_DECLARATIONS))?;
                }
            }
        }
    }
    let Some(required) = row_work_for(document, json, shared, shape) else {
        return Ok(false);
    };
    work.consume_many(required)?;
    Ok(true)
}

/// Reserves only traversal that will actually be performed by the alias family.
/// Empty or malformed optional sections reserve no alias-family work.
pub(super) fn row_work_with_shared(
    document: &NormalizedIrDocument,
    json: &compiler::CaptureJson,
    shared: SharedScans,
) -> Option<usize> {
    row_work_for(document, json, shared, BindingShape::Alias)
}

fn row_work_for(
    document: &NormalizedIrDocument,
    json: &compiler::CaptureJson,
    shared: SharedScans,
    shape: BindingShape,
) -> Option<usize> {
    let programs = json.response["programs"]
        .as_array()
        .filter(|rows| rows.len() <= 16)?;
    let utf16_paths: BTreeSet<_> = document
        .files
        .iter()
        .filter(|file| matches!(file.encoding.as_str(), "utf-16le" | "utf-16be"))
        .map(|file| file.path.as_str())
        .collect();
    let offset_work = |path: &str, end: usize, conversions: usize| {
        if path
            .strip_prefix("/__rootlight_project__/")
            .is_some_and(|path| utf16_paths.contains(path))
        {
            // Each conversion scans up to two prefixes in the decoded source.
            end.div_ceil(4096).checked_mul(conversions)?.checked_mul(2)
        } else {
            Some(0)
        }
    };
    let mut rows = 0_usize;
    let mut work = 0_usize;
    for program in programs {
        let Some(values) = program.get(shape.field()) else {
            continue;
        };
        let values = values.as_array()?;
        rows = rows
            .checked_add(values.len())
            .filter(|rows| *rows <= MAX_ROWS)?;
        if values.is_empty() {
            continue;
        }
        let imports = program["imports"].as_array()?;
        let (max_trace, max_module_declarations) = imports.iter().try_fold(
            (0_usize, 0_usize),
            |(max_trace, max_module_declarations), import| {
                let length =
                    number(&import["lookup_end"])?.checked_sub(number(&import["lookup_start"])?)?;
                let paths = import["symbol_declaration_files"]
                    .as_array()
                    .map_or(0, Vec::len);
                Some((max_trace.max(length), max_module_declarations.max(paths)))
            },
        )?;
        work = work.checked_add(imports.len().checked_mul(2)?)?;
        let members = program["source_files"].as_array()?;
        let (agreement, membership, declaration_work) = match shape {
            BindingShape::Alias => (programs.len(), members.len(), 6_usize),
            // The import witness queries indexed membership and reads for
            // two files. Candidate agreement has its own admission.
            BindingShape::DirectAugmentation => (0, 4, 8),
        };
        for value in values {
            let declarations = value["declarations"].as_array()?;
            if declarations.is_empty() || declarations.len() > MAX_DECLARATIONS {
                return None;
            }
            let statement = range(&value["statement"])?;
            let width = statement.end.checked_sub(statement.start)?;
            work = work
                .checked_add(agreement)?
                .checked_add(membership)?
                .checked_add(max_trace)?
                .checked_add(
                    declarations
                        .len()
                        .checked_mul(declaration_work.checked_add(max_module_declarations)?)?,
                )?
                .checked_add(width)?
                .checked_add(offset_work(value["importer"].as_str()?, statement.end, 5)?)?;
            for declaration in declarations {
                let geometry = range(&declaration["declaration"])?;
                work = work.checked_add(offset_work(
                    declaration["path"].as_str()?,
                    geometry.end,
                    4 + DECLARATION_PREFIXES.len(),
                )?)?;
            }
        }
    }
    if rows == 0 {
        return None;
    }
    work.checked_add(if shared.occurrences {
        0
    } else {
        document.occurrences.len()
    })?
    .checked_add(if shared.relations {
        0
    } else {
        document.relations.len()
    })
}

/// Selects complete rows from all applicable Programs and confirms native custody.
/// The caller reserves `row_work` before calling, and application owns all writes.
pub(super) fn select(
    document: &NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    json: &compiler::CaptureJson,
    programs: &program::AliasFrame<'_, '_>,
    (package, work): (Option<&PackageRelations>, &mut ResolutionWorkBudget),
    cancellation: &Cancellation,
) -> Result<Selection, ResolutionError> {
    select_shape(
        document,
        frame,
        capture,
        json,
        programs,
        (package, work),
        (BindingShape::Alias, None),
        cancellation,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows the already admitted Program and native census frames"
)]
pub(super) fn select_shape(
    document: &NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    json: &compiler::CaptureJson,
    programs: &program::AliasFrame<'_, '_>,
    (package, work): (Option<&PackageRelations>, &mut ResolutionWorkBudget),
    (shape, stage): (
        BindingShape,
        Option<&std::cell::Cell<crate::application::DirectAugmentationStage>>,
    ),
    cancellation: &Cancellation,
) -> Result<Selection, ResolutionError> {
    use crate::application::DirectAugmentationStage as Stage;

    let note = |phase| {
        if let Some(stage) = stage {
            stage.set(phase);
        }
    };
    note(Stage::WatchedBindings);
    let agreement_work = (shape == BindingShape::DirectAugmentation).then_some(&mut *work);
    let watched =
        prepare_watches_for(frame, json, programs, (shape, agreement_work), cancellation)?;
    if watched.is_empty() {
        return Ok(Selection::default());
    }
    let mut census = watched.census();
    if shape == BindingShape::DirectAugmentation {
        // A stale optional lease must never trigger another graph traversal.
        note(Stage::ResealedCensusUnavailable);
        let Some(package) = package.filter(|package| package.ready(document)) else {
            return Ok(Selection::default());
        };
        note(Stage::SparseOccurrenceRead);
        if !census.read_package_occurrences(document, package, work, cancellation)? {
            return Ok(Selection::default());
        }
        note(Stage::SparseRelationRead);
        if !census.read_package_relations(document, package, work, cancellation)? {
            return Ok(Selection::default());
        }
    } else {
        census.read_occurrences(document, package, work, cancellation)?;
        census.read_relations(document, package, work, cancellation)?;
    }
    note(Stage::NativeProofSelection);
    if shape == BindingShape::DirectAugmentation {
        watched.reserve_augmentation_routes(work)?;
    }
    select_shape_from_census(
        frame,
        capture,
        programs,
        &watched,
        &census,
        shape,
        cancellation,
    )
}

/// Binds the exact watch set before any shared or standalone native scan runs.
pub(super) fn prepare_watches<'a>(
    frame: &SelectionFrame<'_>,
    json: &compiler::CaptureJson,
    programs: &program::AliasFrame<'_, 'a>,
    cancellation: &Cancellation,
) -> Result<Watched<'a>, ResolutionError> {
    prepare_watches_for(
        frame,
        json,
        programs,
        (BindingShape::Alias, None),
        cancellation,
    )
}

fn prepare_watches_for<'a>(
    frame: &SelectionFrame<'_>,
    json: &compiler::CaptureJson,
    programs: &program::AliasFrame<'_, 'a>,
    (shape, agreement_work): (BindingShape, Option<&mut ResolutionWorkBudget>),
    cancellation: &Cancellation,
) -> Result<Watched<'a>, ResolutionError> {
    let mut observations = Vec::new();
    let mut candidates = BTreeSet::new();
    let mut wanted = BTreeSet::new();
    let mut count = 0_usize;
    for program in &programs.programs {
        cancellation.check()?;
        let mut rows = BTreeMap::new();
        if let Some(values) = program.packet.get(shape.field()) {
            let Some(values) = values.as_array().filter(|values| values.len() <= MAX_ROWS) else {
                return Ok(Watched::default());
            };
            count = count
                .checked_add(values.len())
                .ok_or(ResolutionError::CountOverflow)?;
            if count > MAX_ROWS {
                return Ok(Watched::default());
            }
            if !values.is_empty() {
                let Some(imports) = program.packet["imports"].as_array() else {
                    return Ok(Watched::default());
                };
                let mut index = BTreeMap::new();
                for import in imports {
                    cancellation.check()?;
                    if let Some(key) = import_key(import) {
                        unique(&mut index, key, import);
                    }
                }
                let mut previous = None;
                for value in values {
                    cancellation.check()?;
                    let Some(row) = observation_for(value, shape) else {
                        return Ok(Watched::default());
                    };
                    if previous.is_some_and(|(path, end): (&str, usize)| {
                        if path == row.importer {
                            end > row.specifier.start
                        } else {
                            path.encode_utf16().cmp(row.importer.encode_utf16()).is_gt()
                        }
                    }) {
                        return Ok(Watched::default());
                    }
                    previous = Some((row.importer, row.specifier.end));
                    let Some(imported) =
                        physical(row.imported, row.importer, programs.inputs, &frame.files)
                    else {
                        return Ok(Watched::default());
                    };
                    let Some(local) =
                        physical(row.local, row.importer, programs.inputs, &frame.files)
                    else {
                        return Ok(Watched::default());
                    };
                    let key = (
                        row.importer,
                        row.statement.start,
                        row.statement.end,
                        row.literal.start,
                        row.literal.end,
                    );
                    if index
                        .get(&key)
                        .and_then(|module| *module)
                        .is_none_or(|module| {
                            !program_witness(
                                &row,
                                module,
                                program,
                                programs,
                                frame,
                                json,
                                (shape, cancellation),
                            )
                        })
                    {
                        continue;
                    }
                    for target in &row.declarations {
                        let Some(name) = physical(
                            target.geometry.name,
                            target.path,
                            programs.inputs,
                            &frame.files,
                        ) else {
                            return Ok(Watched::default());
                        };
                        wanted.insert((name.span(), OccurrenceRole::Definition));
                    }
                    wanted.insert((local.span(), OccurrenceRole::Definition));
                    wanted.insert((imported.span(), OccurrenceRole::Reference));
                    wanted.insert((imported.span(), OccurrenceRole::ImportUse));
                    candidates.insert(imported.span());
                    unique(&mut rows, imported.span(), row);
                }
            }
        }
        observations.push(rows);
    }
    if let Some(work) = agreement_work {
        // Each candidate checks membership, reads and row agreement, then
        // collects the configuration witnesses of the applicable Programs.
        let agreement = programs
            .programs
            .iter()
            .try_fold(0_usize, |total, program| {
                total
                    .checked_add(3)?
                    .checked_add(program.configurations.len())
            });
        let visits = agreement
            .and_then(|count| count.checked_mul(candidates.len()))
            .ok_or(ResolutionError::CountOverflow)?;
        work.consume_many(visits)?;
    }
    let mut admitted = BTreeMap::new();
    for span in candidates {
        cancellation.check()?;
        if let Some((row, programs, configurations)) = unanimous(span, programs, &observations) {
            admitted.insert(span, (row.clone(), programs, configurations));
        }
    }
    wanted
        .retain(|(span, role)| *role == OccurrenceRole::Definition || admitted.contains_key(span));
    Ok(Watched { admitted, wanted })
}

/// Uses the same proof checks for shared and independently charged scans.
pub(super) fn select_from_census(
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    programs: &program::AliasFrame<'_, '_>,
    watched: &Watched<'_>,
    census: &Census<'_, '_>,
    cancellation: &Cancellation,
) -> Result<Selection, ResolutionError> {
    select_shape_from_census(
        frame,
        capture,
        programs,
        watched,
        census,
        BindingShape::Alias,
        cancellation,
    )
}

fn select_shape_from_census(
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    programs: &program::AliasFrame<'_, '_>,
    watched: &Watched<'_>,
    census: &Census<'_, '_>,
    shape: BindingShape,
    cancellation: &Cancellation,
) -> Result<Selection, ResolutionError> {
    let mut proofs = Vec::new();
    for (&span, (row, applicable_programs, configurations)) in &watched.admitted {
        cancellation.check()?;
        if let Some(mut proof) = native_proof(
            row,
            span,
            programs,
            frame,
            &census.sites,
            &census.edges,
            shape,
        ) {
            proof.applicable_programs = *applicable_programs;
            proof.inputs.extend(configurations.iter().cloned());
            proof.inputs.sort_unstable();
            proof.inputs.dedup();
            proofs.push(proof);
        }
    }
    let compiler = (!proofs.is_empty()).then(|| {
        (
            capture.provenance.tier,
            capture.provenance.build_context,
            capture.parents.iter().copied().collect(),
        )
    });
    Ok(Selection {
        proofs,
        compiler,
        has_direct_rows: false,
    })
}

#[cfg(test)]
fn observation(value: &Value) -> Option<Observation<'_>> {
    observation_for(value, BindingShape::Alias)
}

fn observation_for(value: &Value, shape: BindingShape) -> Option<Observation<'_>> {
    if !exact(
        value,
        &[
            "importer",
            "statement",
            "module_literal",
            "specifier",
            "imported",
            "local",
            "imported_name",
            "local_name",
            "module",
            "physical_module",
            "type_only",
            "declarations",
        ],
    ) {
        return None;
    }
    let declarations = value["declarations"]
        .as_array()
        .filter(|rows| !rows.is_empty() && rows.len() <= MAX_DECLARATIONS)?;
    let declarations = declarations
        .iter()
        .map(|row| {
            if !exact(row, &["path", "kind", "declaration", "name"]) {
                return None;
            }
            let kind = match row["kind"].as_str()? {
                "interface" => EntityKind::Interface,
                "variable" => EntityKind::Variable,
                "function" => EntityKind::Function,
                "class" => EntityKind::Class,
                "type_alias" => EntityKind::TypeAlias,
                "enum" => EntityKind::Enum,
                _ => return None,
            };
            let geometry = Declaration {
                declaration: range(&row["declaration"])?,
                name: range(&row["name"])?,
            };
            geometry
                .declaration
                .contains(geometry.name)
                .then_some(Target {
                    path: row["path"].as_str()?,
                    kind,
                    geometry,
                })
        })
        .collect::<Option<Vec<_>>>()?;
    if !declarations.windows(2).all(|pair| {
        let [a, b] = pair else { return false };
        if a.path == b.path {
            a.geometry.declaration.end <= b.geometry.declaration.start
        } else {
            a.path.encode_utf16().cmp(b.path.encode_utf16()).is_lt()
        }
    }) {
        return None;
    }
    let row = Observation {
        importer: value["importer"].as_str()?,
        statement: range(&value["statement"])?,
        literal: range(&value["module_literal"])?,
        specifier: range(&value["specifier"])?,
        imported: range(&value["imported"])?,
        local: range(&value["local"])?,
        imported_name: value["imported_name"].as_str()?,
        local_name: value["local_name"].as_str()?,
        module: value["module"].as_str()?,
        physical_module: value["physical_module"].as_str()?,
        type_only: value["type_only"].as_bool()?,
        declarations,
    };
    let written_identifier = |name: &str| {
        !name.contains('\\')
            && rootlight_ecmascript::canonical_ecmascript_identifier(name, 256)
                .is_some_and(|canonical| canonical == name)
    };
    let geometry = match shape {
        BindingShape::Alias => {
            row.imported.end < row.local.start && row.local.end == row.specifier.end
        }
        BindingShape::DirectAugmentation => {
            row.specifier == row.imported
                && row.imported == row.local
                && row.imported_name == row.local_name
                && !row.type_only
        }
    };
    (geometry
        && row.statement.contains(row.specifier)
        && row.statement.contains(row.literal)
        && row.specifier.contains(row.imported)
        && row.specifier.contains(row.local)
        && row.specifier.end < row.literal.start
        && written_identifier(row.imported_name)
        && written_identifier(row.local_name)
        && (row.module.starts_with("./") || row.module.starts_with("../")))
    .then_some(row)
}

fn number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

fn import_key(value: &Value) -> Option<ImportKey<'_>> {
    Some((
        value["importer"].as_str()?,
        number(&value["statement_start"])?,
        number(&value["statement_end"])?,
        number(&value["literal_start"])?,
        number(&value["literal_end"])?,
    ))
}

fn separated_word(text: &str, word: &str) -> bool {
    let Some(tail) = trivia(text).and_then(|head| head.strip_prefix(word)) else {
        return false;
    };
    !tail.is_empty() && trivia(tail) == Some("")
}

fn program_witness(
    row: &Observation<'_>,
    module: &Value,
    program: &program::AliasProgram<'_, '_>,
    programs: &program::AliasFrame<'_, '_>,
    frame: &SelectionFrame<'_>,
    json: &compiler::CaptureJson,
    (shape, cancellation): (BindingShape, &Cancellation),
) -> bool {
    let result = (|| {
        if !program.valid
            || program.library_config_read
            || module["compiler_import"] != true
            || module["side_effect_only"] != false
            || module["literal"] != row.module
            || module["target"] != row.physical_module
        {
            return None;
        }
        let (text, file) = programs.inputs.get(row.importer)?;
        if row.imported.get(text)? != row.imported_name
            || row.local.get(text)? != row.local_name
            || (shape == BindingShape::Alias
                && !separated_word(text.get(row.imported.end..row.local.start)?, "as"))
            || !row.statement.get(text)?.starts_with("import")
            || rootlight_ecmascript::decode_ecmascript_string_literal(
                row.literal.get(text)?,
                cancellation,
            )
            .ok()?
            .as_deref()
                != Some(row.module)
        {
            return None;
        }
        if let Some(prefix) = text
            .get(row.specifier.start..row.imported.start)
            .filter(|prefix| !prefix.is_empty())
            && (!row.type_only || !separated_word(prefix, "type"))
        {
            return None;
        }
        let declaration_files = module["symbol_declaration_files"].as_array()?;
        if shape == BindingShape::DirectAugmentation && !direct_declarations(row, declaration_files)
        {
            return None;
        }
        for target in &row.declarations {
            let (source, target_file) = programs.inputs.get(target.path)?;
            if !program.members.contains(target_file)
                || !program.reads.contains(target_file)
                || !declaration_files.iter().any(|path| path == target.path)
                || target.geometry.name.get(source)? != row.imported_name
                || frame.files.get(target_file)?.language != "typescript"
            {
                return None;
            }
        }
        let (_, selected) = programs.inputs.get(row.physical_module)?;
        let start = number(&module["lookup_start"])?;
        let end = number(&module["lookup_end"])?;
        if start < number(&program.packet["configuration_lookup_end"])?
            || end > number(&program.packet["lookup_end"])?
        {
            return None;
        }
        let mut probes = json.lookups()?.range(start, end)?;
        (program.members.contains(file)
            && program.reads.contains(file)
            && program.members.contains(selected)
            && program.reads.contains(selected)
            && probes.any(|probe| {
                probe["path"] == row.physical_module
                    && probe["outcome"] == "present"
                    && matches!(
                        probe["operation"].as_str(),
                        Some("file_exists" | "read_file")
                    )
            }))
        .then_some(())
    })();
    result.is_some()
}

fn direct_declarations(row: &Observation<'_>, module_files: &[Value]) -> bool {
    if !(2..=MAX_DECLARATIONS).contains(&module_files.len()) {
        return false;
    }
    let files: BTreeSet<_> = row.declarations.iter().map(|target| target.path).collect();
    files.len() == module_files.len()
        && module_files
            .iter()
            .map(Value::as_str)
            .collect::<Option<BTreeSet<_>>>()
            .as_ref()
            == Some(&files)
        && row.declarations.iter().any(|target| {
            target.path == row.physical_module && target.kind == EntityKind::Interface
        })
        && row.declarations.iter().all(|target| {
            target.kind == EntityKind::Interface
                || (target.path == row.physical_module && target.kind == EntityKind::Variable)
        })
}

type Observations<'a> = BTreeMap<SourceSpan, Option<Observation<'a>>>;
type Admitted<'a> = (Observation<'a>, u16, BTreeSet<SourceRef>);

fn unanimous<'a, 'b>(
    span: SourceSpan,
    programs: &program::AliasFrame<'_, '_>,
    observations: &'b [Observations<'a>],
) -> Option<(&'b Observation<'a>, u16, BTreeSet<SourceRef>)> {
    let mut selected = None;
    let mut mask = 0_u16;
    let mut configurations = BTreeSet::new();
    for (ordinal, (program, rows)) in programs.programs.iter().zip(observations).enumerate() {
        if !program.members.contains(&span.file()) {
            continue;
        }
        if !program.valid || !program.reads.contains(&span.file()) {
            return None;
        }
        let row = rows.get(&span)?.as_ref()?;
        if selected.is_some_and(|selected| selected != row) {
            return None;
        }
        selected = Some(row);
        mask |= 1_u16.checked_shl(u32::try_from(ordinal).ok()?)?;
        configurations.extend(program.configurations.iter().cloned());
    }
    Some((selected?, mask, configurations))
}

fn structural(frame: &SelectionFrame<'_>, provenance: FactId, site: &SourceRef) -> bool {
    let Some(file) = frame.files.get(&site.span().file()) else {
        return false;
    };
    let Some(producer) = frame.provenance.get(&provenance) else {
        return false;
    };
    let Some(full) = file.evidence.source.as_ref() else {
        return false;
    };
    current(full, &frame.files)
        && current(site, &frame.files)
        && contains(full, site)
        && full.span().start_byte() == 0
        && full.span().end_byte() == file.byte_length
        && file.language == "typescript"
        && provenance == file.provenance
        && producer.repository == file.repository
        && producer.generation == file.generation
        && producer.language == "typescript"
        && producer.producer_kind == ProducerKind::Derivation
        && producer.producer.name() == "rootlight-project-semantics"
        && producer.tier == AnalysisTier::TierB
        && producer.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
        && producer.rule.as_deref() == Some("rootlight.project-structural.v1")
        && producer.derivation_parents.is_empty()
        && producer.input_sources.as_slice() == std::slice::from_ref(full)
        && producer.evidence_sources.as_slice() == std::slice::from_ref(full)
        && derive_provenance_record_id(producer).ok() == Some(producer.id)
}

fn home_module(frame: &SelectionFrame<'_>, id: SymbolId, site: &SourceRef) -> bool {
    let Some(file) = frame.files.get(&site.span().file()) else {
        return false;
    };
    frame.entity(id).is_some_and(|module| {
        module.kind == EntityKind::Module
            && module.language == "typescript"
            && module.repository == file.repository
            && module.generation == file.generation
            && module.container == Some(ContainerRef::File(file.id))
            && module.canonical_name == file.path
            && module.evidence.source == file.evidence.source
            && structural(frame, module.provenance, site)
    })
}

fn relative_augmentation_scope<'a>(
    frame: &SelectionFrame<'a>,
    owner: SymbolId,
    declaration: &SourceRef,
) -> Option<&'a SourceRef> {
    let namespace = frame.entity(owner)?;
    let Some(ContainerRef::Entity(module)) = namespace.container else {
        return None;
    };
    let source = namespace.evidence.source.as_ref()?;
    // Relative module names cannot come from identifier-named TypeScript namespaces.
    (namespace.kind == EntityKind::Namespace
        && namespace.language == "typescript"
        && namespace.repository == declaration.repository()
        && namespace.generation == declaration.generation()
        && !namespace
            .flags
            .contains(&rootlight_ir::EntityFlag::Synthetic)
        && (namespace.canonical_name.starts_with("./")
            || namespace.canonical_name.starts_with("../"))
        && contains(source, declaration)
        && source.span().start_byte() < declaration.span().start_byte()
        && declaration.span().end_byte() < source.span().end_byte()
        && structural(frame, namespace.provenance, source)
        && home_module(frame, module, source))
    .then_some(source)
}

fn matches_direct_augmentation_route(
    importer: &str,
    module: &str,
    physical: &str,
    inputs: &BTreeMap<String, (&str, rootlight_ids::FileId)>,
) -> bool {
    if module.len() > MAX_AUGMENTATION_SPECIFIER_BYTES {
        return false;
    }
    let Some(importer) = importer.strip_prefix(PROJECT) else {
        return false;
    };
    let Some(candidates) = super::relative_candidates(importer, module) else {
        return false;
    };
    let mut selected = candidates
        .into_iter()
        .map(|candidate| format!("{PROJECT}{candidate}"))
        .filter(|candidate| inputs.contains_key(candidate));
    selected.next().as_deref() == Some(physical) && selected.next().is_none()
}

#[cfg(test)]
#[path = "aliased_import_augmentation_tests.rs"]
mod augmentation_tests;

fn definition<'sites, 'frame>(
    span: SourceSpan,
    kind: EntityKind,
    name: &str,
    sites: &Sites<'sites>,
    frame: &SelectionFrame<'frame>,
) -> Option<(&'sites OccurrenceRecord, &'frame EntityRecord)> {
    let site = (*sites.get(&(span, OccurrenceRole::Definition))?)?;
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        return None;
    };
    let entity = frame.entity(symbol)?;
    (entity.kind == kind
        && entity.language == "typescript"
        && entity.canonical_name == name
        && site.file == span.file()
        && entity.repository == site.repository
        && entity.generation == site.generation
        && own_definition(entity, site, &frame.files)
        && structural(frame, site.provenance, &site.source)
        && derive_occurrence_record_id(site).ok() == Some(site.id))
    .then_some((site, entity))
}

fn matches_base(site: &OccurrenceRecord, base: &BTreeSet<SymbolId>) -> bool {
    match &site.target {
        OccurrenceTarget::Resolved { symbol } => base.len() == 1 && base.contains(symbol),
        OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } => {
            base.len() > 1
                && *completeness == CoverageStatus::Complete
                && usize::try_from(*total_count).ok() == Some(base.len())
                && symbols.iter().eq(base)
        }
        _ => false,
    }
}

fn role_edges<'a>(
    site: &OccurrenceRecord,
    base: &BTreeSet<SymbolId>,
    edges: &Edges<'a>,
) -> Option<Vec<RelationRecord>> {
    let mut matched = BTreeSet::new();
    let related = edges.get(&site.id)?.as_ref()?;
    for edge in related {
        let RelationEndpoint::Entity(target) = edge.object else {
            return None;
        };
        if edge.subject != RelationEndpoint::Occurrence(site.id)
            || edge.predicate != RelationPredicate::RefersTo
            || edge.repository != site.repository
            || edge.generation != site.generation
            || edge.provenance != site.provenance
            || edge.confidence != site.confidence
            || edge.evidence_kind != EvidenceKind::Derived
            || edge.evidence.source.as_ref() != Some(&site.source)
            || !edge.evidence.derivation.is_empty()
            || !matched.insert(target)
            || derive_relation_record_id(edge).ok() != Some(edge.id)
        {
            return None;
        }
    }
    (matched == *base).then(|| related.iter().map(|edge| (**edge).clone()).collect())
}

fn native_proof(
    row: &Observation<'_>,
    span: SourceSpan,
    programs: &program::AliasFrame<'_, '_>,
    frame: &SelectionFrame<'_>,
    sites: &Sites<'_>,
    edges: &Edges<'_>,
    shape: BindingShape,
) -> Option<Proof> {
    let reference = (*sites.get(&(span, OccurrenceRole::Reference))?)?;
    let import_use = (*sites.get(&(span, OccurrenceRole::ImportUse))?)?;
    let owner = reference.enclosing?;
    let statement = physical(row.statement, row.importer, programs.inputs, &frame.files)?;
    let literal = physical(row.literal, row.importer, programs.inputs, &frame.files)?;
    let local = physical(row.local, row.importer, programs.inputs, &frame.files)?;
    let (alias_definition, alias) = definition(
        local.span(),
        EntityKind::Import,
        row.local_name,
        sites,
        frame,
    )?;
    if !home_module(frame, owner, &reference.source)
        || alias.container != Some(ContainerRef::Entity(owner))
        || reference.source != import_use.source
        || reference.provenance != import_use.provenance
        || ![reference, import_use].into_iter().all(|site| {
            is_site(site)
                && site.enclosing == Some(owner)
                && site.file == span.file()
                && site.repository == statement.repository()
                && site.generation == statement.generation()
                && structural(frame, site.provenance, &site.source)
                && site.syntactic_text_hash == content_hash(row.imported_name.as_bytes())
                && site.evidence.source.as_ref() == Some(&site.source)
                && site.evidence.derivation.is_empty()
                && derive_occurrence_record_id(site).ok() == Some(site.id)
        })
    {
        return None;
    }
    let mut base = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut inputs = vec![statement.clone(), literal, local, reference.source.clone()];
    let mut parents = BTreeSet::from([
        FactRef::Entity(owner),
        FactRef::Entity(alias.id),
        FactRef::Fact(alias_definition.id),
        FactRef::Fact(reference.provenance),
    ]);
    for target in &row.declarations {
        let name = physical(
            target.geometry.name,
            target.path,
            programs.inputs,
            &frame.files,
        )?;
        let full = physical(
            target.geometry.declaration,
            target.path,
            programs.inputs,
            &frame.files,
        )?;
        let (definition, destination) =
            definition(name.span(), target.kind, row.imported_name, sites, frame)?;
        let Some(ContainerRef::Entity(declaration_owner)) = destination.container else {
            return None;
        };
        let is_physical = target.path == row.physical_module;
        let home = home_module(frame, declaration_owner, &name);
        if is_physical && !home {
            return None;
        }
        if !home || (shape == BindingShape::DirectAugmentation && !is_physical) {
            let source = relative_augmentation_scope(frame, declaration_owner, &full)?;
            if shape == BindingShape::DirectAugmentation
                && !matches_direct_augmentation_route(
                    target.path,
                    &frame.entity(declaration_owner)?.canonical_name,
                    row.physical_module,
                    programs.inputs,
                )
            {
                return None;
            }
            inputs.push(source.clone());
            parents.insert(FactRef::Entity(declaration_owner));
        }
        if !declaration_geometry(
            destination,
            target.geometry,
            target.path,
            programs.inputs,
            &frame.files,
            DECLARATION_PREFIXES,
        ) || !targets.insert(destination.id)
        {
            return None;
        }
        if target.path == row.physical_module {
            base.insert(destination.id);
        }
        inputs.extend([full, name]);
        parents.extend([
            FactRef::Entity(destination.id),
            FactRef::Fact(definition.id),
        ]);
    }
    if base.is_empty()
        || base.len() == targets.len()
        || !matches_base(reference, &base)
        || !matches_base(import_use, &base)
    {
        return None;
    }
    let mut native_edges = role_edges(reference, &base, edges)?;
    native_edges.extend(role_edges(import_use, &base, edges)?);
    native_edges.sort_unstable_by_key(|edge| edge.id);
    Some(Proof {
        reference: reference.clone(),
        import_use: import_use.clone(),
        native_edges,
        base,
        targets,
        statement,
        inputs,
        parents: parents.into_iter().collect(),
        applicable_programs: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, GenerationId, RepositoryId};
    use rootlight_ir::{Confidence, FactEvidence, FileRecord};
    use serde_json::json;

    #[test]
    fn sparse_package_watch_matches_full_census_and_charges_stale_fallback() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let unrelated = FileId::from_bytes([6; 20]);
        let mut collision_bytes = [7; 20];
        collision_bytes[0] = file.as_bytes()[0];
        collision_bytes[1] = file.as_bytes()[1];
        let prefix_collision = FileId::from_bytes(collision_bytes);
        let producer = FactId::from_bytes([4; 20]);
        let target = SymbolId::from_bytes([5; 20]);
        let text =
            "import { value as local } from './target';\ninterface value {}\ninterface value {}";
        let length = u64::try_from(text.len()).unwrap();
        let digest = content_hash(text.as_bytes());
        let path = "/__rootlight_project__/entry.ts";
        let offsets: Vec<_> = text
            .match_indices("value")
            .map(|(start, _)| start)
            .collect();
        let evidence = |source| FactEvidence {
            source,
            derivation: Vec::new(),
        };
        let source_for = |file, start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, start, end).unwrap(),
                digest,
                None,
            )
        };
        let source = |start, end| source_for(file, start, end);
        let occurrence = |id, start: usize, width: usize, role, syntax: &str| {
            let place = source(
                u64::try_from(start).unwrap(),
                u64::try_from(start + width).unwrap(),
            );
            OccurrenceRecord {
                id: FactId::from_bytes([id; 20]),
                repository,
                generation,
                file,
                source: place.clone(),
                role,
                enclosing: Some(target),
                target: OccurrenceTarget::Resolved { symbol: target },
                syntactic_text_hash: digest,
                syntax_kind: syntax.to_owned(),
                provenance: producer,
                confidence: Confidence::new(900).unwrap(),
                evidence: evidence(Some(place)),
            }
        };
        let mut document = NormalizedIrDocument::empty(repository, generation);
        let file_row = |id, path: &str| FileRecord {
            id,
            repository,
            generation,
            path: path.to_owned(),
            path_locator: None,
            content_hash: digest,
            byte_length: length,
            language: "typescript".to_owned(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: producer,
            evidence: evidence(Some(source_for(id, 0, length))),
        };
        document.files.extend([
            file_row(file, "entry.ts"),
            file_row(unrelated, "unrelated.ts"),
            file_row(prefix_collision, "collision.ts"),
        ]);
        document.occurrences.extend([
            occurrence(10, offsets[0], 5, OccurrenceRole::Reference, SYNTAX),
            occurrence(11, offsets[0], 5, OccurrenceRole::ImportUse, SYNTAX),
            occurrence(
                12,
                offsets[0],
                5,
                OccurrenceRole::Reference,
                "typescript.identifier.reference",
            ),
            occurrence(
                13,
                18,
                5,
                OccurrenceRole::Definition,
                "typescript.alias.definition",
            ),
            occurrence(
                14,
                offsets[1],
                5,
                OccurrenceRole::Definition,
                "typescript.interface.definition",
            ),
            occurrence(
                15,
                offsets[2],
                5,
                OccurrenceRole::Definition,
                "typescript.interface.definition",
            ),
            occurrence(
                16,
                offsets[1],
                5,
                OccurrenceRole::Definition,
                "typescript.interface.definition",
            ),
        ]);
        let foreign_occurrence = |id, file| {
            let mut row = occurrence(id, offsets[0], 5, OccurrenceRole::Reference, SYNTAX);
            row.file = file;
            row.source = source_for(
                file,
                row.source.span().start_byte(),
                row.source.span().end_byte(),
            );
            row.evidence = evidence(Some(row.source.clone()));
            row
        };
        document
            .occurrences
            .push(foreign_occurrence(17, prefix_collision));
        document
            .occurrences
            .extend((100..164).map(|id| foreign_occurrence(id, unrelated)));
        let import_use = &document.occurrences[1];
        document.relations.push(RelationRecord {
            id: FactId::from_bytes([80; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Entity(target),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Occurrence(import_use.id),
            confidence: import_use.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: producer,
            evidence: evidence(Some(import_use.source.clone())),
        });
        let mut unrelated_edge = document.relations[0].clone();
        unrelated_edge.id = FactId::from_bytes([81; 20]);
        unrelated_edge.object = RelationEndpoint::Occurrence(document.occurrences[7].id);
        unrelated_edge.evidence = evidence(Some(document.occurrences[7].source.clone()));
        document.relations.push(unrelated_edge);
        let source_request = |path, id: FileId| {
            json!({"path": path, "file_id": id.to_string(),
                "content_hash": digest.to_string(), "text": text})
        };
        let request = json!({"sources": [
            source_request("entry.ts", file),
            source_request("unrelated.ts", unrelated),
            source_request("collision.ts", prefix_collision),
        ]});
        let response = json!({"programs": [{(FIELD): [{
            "importer": path, "statement": {"start": 0, "end": 42},
            "module_literal": {"start": 31, "end": 41}, "specifier": {"start": 9, "end": 23},
            "imported": {"start": 9, "end": 14}, "local": {"start": 18, "end": 23},
            "imported_name": "value", "local_name": "local", "module": "./target",
            "physical_module": path, "type_only": false,
            "declarations": offsets[1..].iter().map(|start| json!({"path": path, "kind": "interface",
                "declaration": {"start": start - 10, "end": start + 8},
                "name": {"start": start, "end": start + 5}})).collect::<Vec<_>>()
        }]}]});
        let cancel = Cancellation::new();
        let json = compiler::CaptureJson::parse(
            request.to_string().as_bytes(),
            response.to_string().as_bytes(),
            &cancel,
        )
        .unwrap()
        .unwrap();
        let mut package = PackageRelations::default();
        package
            .prepare_occurrence_watches(&document, &json, &cancel)
            .unwrap();
        assert_eq!(package.occurrences.len(), 5);
        assert_eq!(package.work(), 20);
        for (ordinal, occurrence) in document.occurrences.iter().enumerate() {
            package.observe_occurrence(ordinal, occurrence);
        }
        for (ordinal, edge) in document.relations.iter().enumerate() {
            package.observe_relation(ordinal, edge);
        }
        package.seal(&document);
        assert_eq!(package.occurrence_work, 35);
        assert_eq!(package.work(), 38);
        assert!(!package.edges.contains_key(&document.occurrences[7].id));
        let watched = Watched {
            wanted: package.occurrences.keys().copied().collect(),
            ..Watched::default()
        };
        {
            let mut noisy = document.clone();
            noisy
                .occurrences
                .extend((165..246).map(|id| {
                    occurrence(id, offsets[0] + 1, 5, OccurrenceRole::Reference, SYNTAX)
                }));
            let mut direct =
                PackageRelations::watch_direct_test_sites(watched.wanted.iter().copied());
            let mut legacy = PackageRelations::default();
            legacy
                .prepare_occurrence_watches(&noisy, &json, &cancel)
                .unwrap();
            let startup = legacy.work();
            for watch in [&mut direct, &mut legacy] {
                for (ordinal, site) in noisy.occurrences.iter().enumerate() {
                    watch.observe_occurrence(ordinal, site);
                }
                for (ordinal, edge) in noisy.relations.iter().enumerate() {
                    watch.observe_relation(ordinal, edge);
                }
                watch.seal(&noisy);
            }
            assert_eq!(legacy.work() - startup - direct.work(), 81);
            assert_eq!(
                direct_watch_bucket(
                    noisy.occurrences[0].source.span(),
                    OccurrenceRole::Reference
                ),
                direct_watch_bucket(
                    noisy.occurrences[7].source.span(),
                    OccurrenceRole::Reference
                ),
            );
            assert!(!direct.edges.contains_key(&noisy.occurrences[7].id));
            let mut filtered = watched.census();
            let mut full = watched.census();
            let mut work = ResolutionWorkBudget::new(100);
            assert!(
                filtered
                    .read_package_occurrences(&noisy, &direct, &mut work, &cancel)
                    .unwrap()
            );
            assert!(
                filtered
                    .read_package_relations(&noisy, &direct, &mut work, &cancel)
                    .unwrap()
            );
            full.scan_occurrences(&noisy, &cancel).unwrap();
            full.scan_relations(&noisy, &cancel).unwrap();
            assert_eq!(filtered.sites, full.sites);
            assert_eq!(filtered.edges, full.edges);
        }
        {
            let mut sparse = watched.census();
            let mut work = ResolutionWorkBudget::new(100);
            sparse
                .read_occurrences(&document, Some(&package), &mut work, &cancel)
                .unwrap();
            assert_eq!(work.consumed(), 12);
            let mut full = watched.census();
            full.scan_occurrences(&document, &cancel).unwrap();
            assert_eq!(sparse.sites, full.sites);
            assert_eq!(
                sparse.sites[&(
                    document.occurrences[0].source.span(),
                    OccurrenceRole::Reference
                )],
                None
            );
            assert_eq!(
                sparse.sites[&(
                    document.occurrences[4].source.span(),
                    OccurrenceRole::Definition
                )],
                None
            );
            sparse
                .read_relations(&document, Some(&package), &mut work, &cancel)
                .unwrap();
            full.scan_relations(&document, &cancel).unwrap();
            assert_eq!(sparse.edges, full.edges);
            assert_eq!(sparse.edges[&document.occurrences[1].id], None);
        }
        document.occurrences.swap(0, 2);
        let mut stale = watched.census();
        let mut work = ResolutionWorkBudget::new(document.occurrences.len());
        assert!(matches!(
            stale.read_occurrences(&document, Some(&package), &mut work, &cancel),
            Err(ResolutionError::WorkLimit { .. })
        ));
        let mut work = ResolutionWorkBudget::new(100);
        stale
            .read_occurrences(&document, Some(&package), &mut work, &cancel)
            .unwrap();
        let mut full = watched.census();
        full.scan_occurrences(&document, &cancel).unwrap();
        assert_eq!(stale.sites, full.sites);
        assert!(work.consumed() > document.occurrences.len());
        package.occurrence_work = MAX_PACKAGE_CENSUS_WORK;
        package.seal(&document);
        assert!(!package.matches_occurrences(&document));
        assert!(!package.matches(&document));

        assert_final_ordinals(&mut document, &json, &cancel);
    }

    fn assert_final_ordinals(
        document: &mut NormalizedIrDocument,
        capture: &compiler::CaptureJson,
        cancellation: &Cancellation,
    ) {
        document.occurrences.swap(0, 2);
        let reference = document.occurrences[0].clone();
        let import_use = document.occurrences[1].clone();
        let foreign_site = document.occurrences.remove(2);
        let foreign_edge = document.relations.remove(0);
        let RelationEndpoint::Entity(target) = foreign_edge.subject else {
            panic!("foreign edge must be incoming from an entity");
        };
        let native_edge = |site: &OccurrenceRecord, byte| RelationRecord {
            id: FactId::from_bytes([byte; 20]),
            subject: RelationEndpoint::Occurrence(site.id),
            object: RelationEndpoint::Entity(target),
            ..foreign_edge.clone()
        };
        let import_use_edge = native_edge(&import_use, 79);
        let reference_edge = native_edge(&reference, 82);
        document
            .relations
            .extend([reference_edge.clone(), import_use_edge.clone()]);
        let proof = Proof {
            reference,
            import_use,
            native_edges: vec![import_use_edge, reference_edge],
            base: BTreeSet::from([target]),
            targets: BTreeSet::new(),
            statement: foreign_site.source.clone(),
            inputs: Vec::new(),
            parents: Vec::new(),
            applicable_programs: 1,
        };
        let census = |document: &NormalizedIrDocument| {
            let mut package = PackageRelations::default();
            package
                .prepare_occurrence_watches(document, capture, cancellation)
                .unwrap();
            for (ordinal, site) in document.occurrences.iter().enumerate() {
                package.observe_occurrence(ordinal, site);
            }
            for (ordinal, edge) in document.relations.iter().enumerate() {
                package.observe_relation(ordinal, edge);
            }
            package.seal(document);
            package
        };
        let mut work = ResolutionWorkBudget::new(100);
        let package = census(document);
        let ordinals = package
            .final_ordinals(document, &proof, &mut work, cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(ordinals.occurrences, [0, 1]);
        assert_eq!(ordinals.native_edges, vec![2, 1]);
        assert_eq!(work.consumed(), 8);
        assert!(matches!(
            package.final_ordinals(
                document,
                &proof,
                &mut ResolutionWorkBudget::new(7),
                cancellation,
            ),
            Err(ResolutionError::WorkLimit { .. })
        ));

        let rejects = |package: &PackageRelations, document: &NormalizedIrDocument| {
            assert!(
                package
                    .final_ordinals(
                        document,
                        &proof,
                        &mut ResolutionWorkBudget::new(100),
                        cancellation
                    )
                    .unwrap()
                    .is_none()
            );
        };
        let occurrence_confidence = document.occurrences[0].confidence;
        document.occurrences[0].confidence = Confidence::new(1).unwrap();
        rejects(&package, document);
        document.occurrences[0].confidence = occurrence_confidence;
        let edge_confidence = document.relations[1].confidence;
        document.relations[1].confidence = Confidence::new(1).unwrap();
        rejects(&package, document);
        document.relations[1].confidence = edge_confidence;

        document.occurrences.push(foreign_site);
        rejects(&census(document), document);
        document.occurrences.pop();
        document.occurrences.push(proof.reference.clone());
        rejects(&census(document), document);
        document.occurrences.pop();

        document.relations.push(foreign_edge);
        rejects(&census(document), document);
        document.relations.pop();
        document.relations.push(proof.native_edges[0].clone());
        rejects(&census(document), document);
        document.relations.last_mut().unwrap().id = FactId::from_bytes([83; 20]);
        rejects(&census(document), document);
        document.relations.truncate(2);
        rejects(&census(document), document);
    }
}
