//! Source-owned TypeScript bindings under retained compiler Programs.
//! Module, JSX and property certificates retain separate source authority;
//! none establishes effective-build completeness or runtime property values.

pub(crate) mod aliased_imports;
mod ambient;
mod compiler;
pub(crate) mod export_equals;
mod extensions;
pub(crate) mod jsx;
mod keys;
pub(crate) mod library_keys;
pub(crate) mod local_keys;
pub(crate) mod package_globals;
mod program;
pub(crate) mod property;
mod source_occurrences;
pub(crate) mod umd;
pub(crate) mod umd_constructor_alias;

pub(crate) use extensions::{CaptureCensus, ExtensionPreparation};
pub(crate) use source_occurrences::SourceOccurrences;

pub(crate) struct Preparation {
    pub(crate) extensions: ExtensionPreparation,
    pub(crate) occurrences: Option<SourceOccurrences>,
    project_imports: Option<ProjectImports>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct BindingSites {
    pub(crate) umd: bool,
    pub(crate) export_equals: bool,
    constructor_call: bool,
    umd_export: bool,
    package_global_call: bool,
    aliased_import: bool,
    retain_alias_admission: bool,
}

impl BindingSites {
    pub(crate) fn observe(&mut self, occurrence: &OccurrenceRecord) {
        self.umd |= umd::is_site(occurrence);
        self.export_equals |= export_equals::is_site(occurrence);
        self.constructor_call |= umd_constructor_alias::is_call(occurrence);
        self.umd_export |= umd_constructor_alias::is_definition(occurrence);
        self.package_global_call |= package_globals::is_call(occurrence);
        self.aliased_import |= aliased_imports::is_site(occurrence);
    }

    pub(crate) fn active(self) -> bool {
        self.umd || self.export_equals || self.package_global_call
    }

    pub(crate) fn without_aliased_imports(self) -> Self {
        Self {
            aliased_import: false,
            retain_alias_admission: self.aliased_import,
            ..self
        }
    }

    pub(crate) fn aliased_imports_only(self) -> Self {
        Self {
            aliased_import: self.aliased_import,
            ..Self::default()
        }
    }

    pub(crate) fn has_aliased_imports(self) -> bool {
        self.aliased_import
    }

    fn constructor_alias(self) -> bool {
        // Typed alias rows require a same-Program export assignment. Avoid
        // activating a separate frame for older constructor and alias facts.
        self.constructor_call && self.umd_export && self.export_equals
    }
}

pub(crate) struct SelectionFrame<'a> {
    pub(crate) files: BTreeMap<FileId, &'a FileRecord>,
    pub(crate) entities: BTreeMap<SymbolId, &'a EntityRecord>,
    pub(crate) provenance: BTreeMap<FactId, &'a ProvenanceRecord>,
    pub(crate) contains: BTreeMap<SymbolId, Option<&'a rootlight_ir::RelationRecord>>,
    pub(crate) related_occurrences: std::collections::BTreeSet<FactId>,
    entity_slots: Option<(&'a EntitySlots, &'a [EntityRecord])>,
    addresses: [usize; 4],
    lengths: [usize; 4],
}

/// Entity membership from package publication with final ordinals for alias selection.
pub(crate) struct EntitySlots {
    ordinals: BTreeMap<SymbolId, usize>,
    frame: Option<(usize, usize)>,
}

impl EntitySlots {
    pub(crate) fn new(
        entities: &[EntityRecord],
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let mut ordinals = BTreeMap::new();
        for (ordinal, entity) in entities.iter().enumerate() {
            cancellation.check()?;
            if ordinals.insert(entity.id, ordinal).is_some() {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
        }
        Ok(Self {
            ordinals,
            frame: None,
        })
    }

    pub(crate) fn ordinal(&self, symbol: SymbolId) -> Option<usize> {
        self.ordinals.get(&symbol).copied()
    }

    pub(crate) fn record(&mut self, symbol: SymbolId, ordinal: usize) {
        self.ordinals.insert(symbol, ordinal);
    }

    pub(crate) fn seal(mut self, entities: &[EntityRecord]) -> Self {
        self.frame = Some((entities.as_ptr() as usize, entities.len()));
        self
    }

    fn matches(&self, entities: &[EntityRecord]) -> bool {
        self.frame == Some((entities.as_ptr() as usize, entities.len()))
            && self.ordinals.len() == entities.len()
    }
}

impl<'a> SelectionFrame<'a> {
    pub(crate) fn build(
        document: &'a rootlight_ir::NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_contains(document, false, cancellation)
    }

    pub(crate) fn build_with_contains(
        document: &'a rootlight_ir::NormalizedIrDocument,
        include_contains: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_frame(document, include_contains, None, cancellation)
    }

    fn build_frame(
        document: &'a rootlight_ir::NormalizedIrDocument,
        include_contains: bool,
        entity_slots: Option<&'a EntitySlots>,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_producers(document, include_contains, entity_slots, None, cancellation)
    }

    fn build_with_producers(
        document: &'a rootlight_ir::NormalizedIrDocument,
        include_contains: bool,
        entity_slots: Option<&'a EntitySlots>,
        native: Option<&BTreeMap<FactId, usize>>,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        cancellation.check()?;
        #[cfg(test)]
        SELECTION_FRAME_BUILDS.with(|count| count.set(count.get() + 1));
        let mut files = BTreeMap::new();
        let mut entities = BTreeMap::new();
        let mut provenance = BTreeMap::new();
        let mut contains = BTreeMap::new();
        let mut related_occurrences = std::collections::BTreeSet::new();
        for file in &document.files {
            cancellation.check()?;
            files.insert(file.id, file);
        }
        if entity_slots.is_none() {
            for entity in &document.entities {
                cancellation.check()?;
                entities.insert(entity.id, entity);
            }
        }
        if let Some(native) = native {
            for (&id, &ordinal) in native {
                cancellation.check()?;
                let record = document
                    .provenance
                    .get(ordinal)
                    .filter(|record| record.id == id)
                    .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
                provenance.insert(id, record);
            }
        } else {
            for record in &document.provenance {
                cancellation.check()?;
                provenance.insert(record.id, record);
            }
        }
        if include_contains {
            for edge in &document.relations {
                cancellation.check()?;
                for endpoint in [edge.subject, edge.object] {
                    if let rootlight_ir::RelationEndpoint::Occurrence(id) = endpoint {
                        related_occurrences.insert(id);
                    }
                }
                if edge.predicate == rootlight_ir::RelationPredicate::Contains
                    && let rootlight_ir::RelationEndpoint::Entity(symbol) = edge.object
                {
                    contains
                        .entry(symbol)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(edge));
                }
            }
        }
        Ok(Self {
            files,
            entities,
            provenance,
            contains,
            related_occurrences,
            entity_slots: entity_slots.map(|slots| (slots, document.entities.as_slice())),
            addresses: [
                document.files.as_ptr() as usize,
                document.entities.as_ptr() as usize,
                document.provenance.as_ptr() as usize,
                document.relations.as_ptr() as usize,
            ],
            lengths: [
                document.files.len(),
                document.entities.len(),
                document.provenance.len(),
                document.relations.len(),
            ],
        })
    }

    pub(super) fn entity(&self, symbol: SymbolId) -> Option<&'a EntityRecord> {
        if let Some((slots, rows)) = self.entity_slots {
            let ordinal = slots.ordinal(symbol)?;
            return rows.get(ordinal).filter(|entity| entity.id == symbol);
        }
        self.entities.get(&symbol).copied()
    }

    pub(crate) fn check(
        &self,
        document: &rootlight_ir::NormalizedIrDocument,
    ) -> Result<(), ResolutionError> {
        if self.addresses
            != [
                document.files.as_ptr() as usize,
                document.entities.as_ptr() as usize,
                document.provenance.as_ptr() as usize,
                document.relations.as_ptr() as usize,
            ]
            || self.lengths
                != [
                    document.files.len(),
                    document.entities.len(),
                    document.provenance.len(),
                    document.relations.len(),
                ]
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        Ok(())
    }
}

#[cfg(test)]
std::thread_local! { static SELECTION_FRAME_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

pub(crate) fn selected_work(
    document: &rootlight_ir::NormalizedIrDocument,
    preparation: &ExtensionPreparation,
    sites: BindingSites,
) -> Result<usize, ResolutionError> {
    let jsx = jsx::required_work(document, preparation)?;
    let property = property::required_work(document, preparation)?;
    let library = library_keys::required_work(document, preparation)?;
    let local = local_keys::required_work(document, preparation)?;
    let active = preparation.selection_families();
    let shared = if active > 1 {
        document
            .files
            .len()
            .checked_add(document.entities.len())
            .and_then(|work| work.checked_add(document.provenance.len()))
            .and_then(|work| work.checked_add(preparation.shared_capture_work()))
            .and_then(|work| work.checked_mul(active - 1))
            .and_then(|work| {
                if !preparation.jsx.is_empty() {
                    work.checked_sub(
                        document
                            .provenance
                            .iter()
                            .filter(|record| record.producer_kind == ProducerKind::Rule)
                            .count(),
                    )
                } else {
                    Some(work)
                }
            })
            .and_then(|work| {
                if preparation.has_library_and_local() {
                    work.checked_add(document.relations.len())
                } else {
                    Some(work)
                }
            })
            .ok_or(ResolutionError::CountOverflow)?
    } else {
        0
    };
    let standalone_bindings = if sites.active() && active == 0 {
        binding_frame_work(document, preparation.shared_capture_work())?
    } else {
        0
    };
    jsx.checked_add(property)
        .and_then(|work| work.checked_add(library))
        .and_then(|work| work.checked_add(local))
        .and_then(|work| work.checked_sub(shared))
        .and_then(|work| work.checked_add(standalone_bindings))
        .ok_or(ResolutionError::CountOverflow)
}

pub(crate) struct SelectedProofs {
    pub(crate) library: Vec<library_keys::Proof>,
    pub(crate) local: Vec<local_keys::Proof>,
    pub(crate) jsx: Vec<jsx::Proof>,
    pub(crate) property: Vec<property::Proof>,
    pub(crate) bindings: SelectedBindings,
}

#[derive(Default)]
pub(crate) struct SelectedBindings {
    pub(crate) umd: Vec<umd::Proof>,
    pub(crate) export_equals: Vec<export_equals::Proof>,
    pub(crate) constructor_alias: Vec<umd::Proof>,
    pub(crate) package_globals: package_globals::Selection,
    pub(crate) aliased_imports: aliased_imports::Selection,
    pub(crate) pending: usize,
    project_imports: Option<ProjectImports>,
}

pub(crate) fn select_shared(
    document: &rootlight_ir::NormalizedIrDocument,
    preparation: &Preparation,
    work: &mut ResolutionWorkBudget,
    bounded: bool,
    sites: BindingSites,
    cancellation: &Cancellation,
) -> Result<SelectedProofs, ResolutionError> {
    // All consumers borrow this immutable frame and return owned plans before
    // any application can append provenance, references or relations.
    preparation.extensions.check_frame(&document.extensions)?;
    preparation
        .occurrences
        .as_ref()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?
        .check_frame(&document.occurrences)?;
    let include_contains = !preparation.extensions.library_keys.is_empty()
        || !preparation.extensions.local_keys.is_empty();
    let frame = SelectionFrame::build_with_contains(document, include_contains, cancellation)?;
    let Some(capture) = preparation.extensions.capture(
        &frame.files,
        &frame.provenance,
        &document.extensions,
        cancellation,
    )?
    else {
        return Ok(SelectedProofs {
            library: Vec::new(),
            local: Vec::new(),
            jsx: Vec::new(),
            property: Vec::new(),
            bindings: SelectedBindings::default(),
        });
    };
    let (property, bindings) = select_observations(
        document,
        &frame,
        capture,
        (
            preparation,
            !preparation.extensions.properties.is_empty(),
            None,
        ),
        sites,
        (work, bounded),
        cancellation,
    )?;
    Ok(SelectedProofs {
        property,
        bindings,
        library: library_keys::select_with_frame(
            document,
            preparation,
            &frame,
            capture,
            cancellation,
        )?,
        local: local_keys::select_with_frame(document, preparation, &frame, capture, cancellation)?,
        jsx: jsx::select_with_frame(document, preparation, &frame, capture, cancellation)?,
    })
}

pub(crate) fn estimate_lookup_work(
    document: &rootlight_ir::NormalizedIrDocument,
    preparation: &Preparation,
    sites: BindingSites,
    cancellation: &Cancellation,
) -> Result<usize, ResolutionError> {
    let include_property = !preparation.extensions.properties.is_empty();
    if !include_property && !sites.active() {
        return Ok(0);
    }
    let frame = SelectionFrame::build(document, cancellation)?;
    let Some(capture) = preparation.extensions.capture(
        &frame.files,
        &frame.provenance,
        &document.extensions,
        cancellation,
    )?
    else {
        return Ok(0);
    };
    let Some(json) = capture.json(cancellation)? else {
        return Ok(0);
    };
    let observation_work = ObservationWork::new(
        document,
        capture,
        json,
        sites,
        include_property,
        preparation.occurrences.is_some(),
    );
    let existing = observation_work
        .bindings
        .map(|estimate| estimate.common != 0);
    let aliased = aliased_import_work(
        document,
        json,
        preparation.occurrences.is_some(),
        observation_work.property.is_some(),
        existing,
        false,
    );
    let required = observation_work
        .required()?
        .checked_add(aliased.unwrap_or(0))
        .ok_or(ResolutionError::CountOverflow)?;
    if observation_work.property.is_none()
        || !preparation
            .occurrences
            .as_ref()
            .is_some_and(SourceOccurrences::has_member_assignments)
        || !umd::header(json, capture)
    {
        return Ok(required);
    }
    let Some(programs) = program::Frame::build(json, &frame.files, cancellation)? else {
        return Ok(required);
    };
    let assignment_work = property::select_with_frame(
        document,
        preparation,
        &frame,
        capture,
        &programs,
        cancellation,
    )?
    .iter()
    .filter_map(|proof| proof.assignment.as_ref())
    .try_fold(0usize, |total, assignment| {
        total
            .checked_add(assignment.effect_count())
            .ok_or(ResolutionError::CountOverflow)
    })?;
    required
        .checked_add(assignment_work)
        .ok_or(ResolutionError::CountOverflow)
}

fn binding_frame_work(
    document: &rootlight_ir::NormalizedIrDocument,
    capture_work: usize,
) -> Result<usize, ResolutionError> {
    [
        document.files.len(),
        document.entities.len(),
        document.provenance.len(),
        capture_work,
    ]
    .into_iter()
    .try_fold(0usize, |total, amount| total.checked_add(amount))
    .ok_or(ResolutionError::CountOverflow)
}

pub(crate) fn select_bindings(
    document: &rootlight_ir::NormalizedIrDocument,
    preparation: &Preparation,
    sites: BindingSites,
    work: &mut ResolutionWorkBudget,
    bounded: bool,
    package_relations: Option<&aliased_imports::PackageRelations>,
    cancellation: &Cancellation,
) -> Result<SelectedBindings, ResolutionError> {
    let mut selected = SelectedBindings::default();
    if !sites.active() && !sites.aliased_import {
        return Ok(selected);
    }
    let frame_work = binding_frame_work(document, preparation.extensions.shared_capture_work())?;
    if frame_work == 0 {
        return Ok(selected);
    }
    if !reserve_observation_work(work, Some(frame_work), bounded)? {
        selected.pending = frame_work;
        return Ok(selected);
    }
    let frame = SelectionFrame::build(document, cancellation)?;
    let Some(capture) = preparation.extensions.capture(
        &frame.files,
        &frame.provenance,
        &document.extensions,
        cancellation,
    )?
    else {
        return Ok(selected);
    };
    let (_, bindings) = select_observations(
        document,
        &frame,
        capture,
        (preparation, false, package_relations),
        sites,
        (work, bounded),
        cancellation,
    )?;
    Ok(bindings)
}

/// Prepares sparse physical alias watches for the package application's final custody pass.
pub(crate) fn prepare_package_alias_census(
    document: &rootlight_ir::NormalizedIrDocument,
    preparation: &Preparation,
    cancellation: &Cancellation,
) -> Result<
    (
        aliased_imports::PackageRelations,
        Option<aliased_imports::PackageRelations>,
    ),
    ResolutionError,
> {
    let mut census = aliased_imports::PackageRelations::default();
    if let Some(capture) = preparation.extensions.cached_capture()
        && matches!(capture.alias_admission(), Some(Some(_)))
        && let Some(json) = capture.json(cancellation)?
    {
        let direct = census.prepare_watches_with_direct(document, json, cancellation)?;
        return Ok((census, direct));
    }
    Ok((census, None))
}

/// Selects aliases after inherited outputs have claimed the shared budget.
pub(crate) fn select_aliased_imports_late(
    document: &rootlight_ir::NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    preparation: (BindingSites, &Preparation),
    package: (
        Option<&aliased_imports::PackageRelations>,
        Option<&CaptureCensus>,
        Option<&EntitySlots>,
    ),
    cancellation: &Cancellation,
) -> Result<aliased_imports::Selection, ResolutionError> {
    select_named_imports_late(
        document,
        work,
        preparation,
        package,
        aliased_imports::BindingShape::Alias,
        cancellation,
    )
}

pub(crate) fn select_direct_augmented_imports_late(
    document: &rootlight_ir::NormalizedIrDocument,
    (work, stage): (
        &mut ResolutionWorkBudget,
        &std::cell::Cell<crate::application::DirectAugmentationStage>,
    ),
    (sites, inherited): (BindingSites, &Preparation),
    (census, package_chunks, entity_slots, native): (
        &aliased_imports::PackageRelations,
        Option<&CaptureCensus>,
        Option<&EntitySlots>,
        &BTreeMap<FactId, usize>,
    ),
    cancellation: &Cancellation,
) -> Result<aliased_imports::Selection, ResolutionError> {
    use crate::application::DirectAugmentationStage as Stage;

    stage.set(Stage::BindingSitesUnavailable);
    if !sites.aliased_import {
        return Ok(aliased_imports::Selection::default());
    }
    stage.set(Stage::ResealedCensusUnavailable);
    if !census.ready(document) {
        return Ok(aliased_imports::Selection::default());
    }
    stage.set(Stage::EntitySlotsUnavailable);
    let Some(entity_slots) = entity_slots.filter(|slots| slots.matches(&document.entities)) else {
        return Ok(aliased_imports::Selection::default());
    };
    stage.set(Stage::CachedCaptureUnavailable);
    let Some(capture) = inherited.extensions.cached_capture() else {
        return Ok(aliased_imports::Selection::default());
    };
    stage.set(Stage::CompilerAdmissionUnavailable);
    let Some(Some(admitted)) = capture.alias_admission() else {
        return Ok(aliased_imports::Selection::default());
    };
    stage.set(Stage::CaptureChunksUnavailable);
    if package_chunks
        .and_then(|chunks| chunks.work(&document.extensions))
        .is_none()
    {
        return Ok(aliased_imports::Selection::default());
    }
    stage.set(Stage::CompilerHeaderUnavailable);
    let Some(json) = capture.json(cancellation)? else {
        return Ok(aliased_imports::Selection::default());
    };
    if !umd::header(json, capture) {
        return Ok(aliased_imports::Selection::default());
    }
    // Legacy selection just authenticated the same cached capture. Its sparse
    // rewrite cannot change files, extensions or old producer ordinals.
    // Only the exact structural producer ordinals selected by the mandatory
    // package walk are needed for these new native role and declaration proofs.
    stage.set(Stage::FrameDebit);
    let frame_work = document
        .files
        .len()
        .checked_mul(3)
        .and_then(|files| files.checked_add(native.len()))
        .and_then(|frame| frame.checked_add(census.work()))
        .ok_or(ResolutionError::CountOverflow)?;
    work.consume_many(frame_work)?;
    let shape = aliased_imports::BindingShape::DirectAugmentation;
    let shared = aliased_imports::SharedScans {
        occurrences: true,
        relations: true,
    };
    stage.set(Stage::RowWorkAdmission);
    if !aliased_imports::reserve_late_work(document, json, shared, shape, work)? {
        return Ok(aliased_imports::Selection::default());
    }
    stage.set(Stage::CurrentInputFrame);
    let frame = SelectionFrame::build_with_producers(
        document,
        false,
        Some(entity_slots),
        Some(native),
        cancellation,
    )?;
    let Some(inputs) = program::inputs(&json.request, &frame.files) else {
        return Ok(aliased_imports::Selection::default());
    };
    stage.set(Stage::ApplicableProgramFrame);
    let Some(programs) = admitted.frame(json, &inputs) else {
        return Ok(aliased_imports::Selection::default());
    };
    aliased_imports::select_shape(
        document,
        &frame,
        capture,
        json,
        &programs,
        (Some(census), work),
        (shape, Some(stage)),
        cancellation,
    )
}

fn select_named_imports_late(
    document: &rootlight_ir::NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    (sites, inherited): (BindingSites, &Preparation),
    (package_relations, package_chunks, entity_slots): (
        Option<&aliased_imports::PackageRelations>,
        Option<&CaptureCensus>,
        Option<&EntitySlots>,
    ),
    shape: aliased_imports::BindingShape,
    cancellation: &Cancellation,
) -> Result<aliased_imports::Selection, ResolutionError> {
    let sites = sites.aliased_imports_only();
    if !sites.aliased_import {
        return Ok(aliased_imports::Selection::default());
    }
    if let Some(package) = package_relations {
        work.consume_many(package.work())?;
    }
    let cached = inherited.extensions.cached_capture();
    let admitted = cached.and_then(compiler::Capture::alias_admission);
    if matches!(admitted, Some(None)) {
        return Ok(aliased_imports::Selection::default());
    }

    let reused_chunks = package_chunks
        .filter(|_| matches!(admitted, Some(Some(_))))
        .and_then(|chunks| chunks.work(&document.extensions));
    let producers = reused_chunks
        .and(package_chunks)
        .and_then(|capture| capture.producers(&document.provenance));
    let entity_slots = entity_slots.filter(|slots| slots.matches(&document.entities));
    let (extensions, chunk_count, capture_work) = if let Some((count, capture_work)) = reused_chunks
    {
        work.consume_many(count)?;
        (None, count, capture_work)
    } else {
        work.consume_many(document.extensions.len())?;
        let current = ExtensionPreparation::build(&document.extensions, cancellation)?;
        let (count, capture_work) = (current.chunks.len(), current.shared_capture_work());
        (Some(current), count, capture_work)
    };
    let mut frame_work = binding_frame_work(document, capture_work)?;
    if entity_slots.is_some() {
        frame_work -= document.entities.len();
    }
    if let Some(producers) = producers {
        frame_work -= document.provenance.len() - producers.len();
        work.consume_many(producers.len())?;
    }
    work.consume_many(frame_work)?;
    let provenance_checks = producers.map_or(document.provenance.len(), BTreeMap::len);
    let checks = document
        .files
        .len()
        .checked_add(provenance_checks)
        .and_then(|total| total.checked_add(chunk_count))
        .ok_or(ResolutionError::CountOverflow)?;
    work.consume_many(checks)?;
    let frame = SelectionFrame::build_with_producers(
        document,
        false,
        entity_slots,
        producers,
        cancellation,
    )?;
    let capture = if let (Some(capture), Some(Some(_))) = (cached, admitted) {
        capture.check_late_capture(document, &frame, chunk_count, cancellation)?;
        capture
    } else {
        let extensions = extensions
            .as_ref()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let Some(capture) = extensions.capture(
            &frame.files,
            &frame.provenance,
            &document.extensions,
            cancellation,
        )?
        else {
            return Ok(aliased_imports::Selection::default());
        };
        capture
    };
    let Some(json) = capture.json(cancellation)? else {
        return Ok(aliased_imports::Selection::default());
    };
    let shared = aliased_imports::SharedScans {
        occurrences: package_relations.is_some_and(|package| package.matches_occurrences(document)),
        relations: package_relations.is_some_and(|package| package.matches(document)),
    };
    if !umd::header(json, capture) {
        return Ok(aliased_imports::Selection::default());
    }
    let has_direct_rows = reused_chunks.is_some()
        && matches!(admitted, Some(Some(_)))
        && aliased_imports::has_rows_for(json, aliased_imports::BindingShape::DirectAugmentation);
    let selection = aliased_imports::Selection {
        has_direct_rows,
        ..Default::default()
    };
    if !aliased_imports::reserve_late_work(document, json, shared, shape, work)? {
        return Ok(selection);
    }
    // Rebuilding the path-to-row view visits both the files and request rows.
    let input_work = document
        .files
        .len()
        .checked_mul(2)
        .ok_or(ResolutionError::CountOverflow)?;
    work.consume_many(input_work)?;
    let mut admitted_selection = if let Some(Some(admitted)) = admitted {
        let Some(inputs) = program::inputs(&json.request, &frame.files) else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let Some(aliases) = admitted.frame(json, &inputs) else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        aliased_imports::select_shape(
            document,
            &frame,
            capture,
            json,
            &aliases,
            (package_relations, work),
            (shape, None),
            cancellation,
        )?
    } else {
        if !program::reserve_late_work(json, work)? {
            return Ok(selection);
        }
        let Some(programs) = program::Frame::build(json, &frame.files, cancellation)? else {
            return Ok(selection);
        };
        aliased_imports::select_shape(
            document,
            &frame,
            capture,
            json,
            &programs.aliases(),
            (package_relations, work),
            (shape, None),
            cancellation,
        )?
    };
    admitted_selection.has_direct_rows = selection.has_direct_rows;
    Ok(admitted_selection)
}

fn select_observations(
    document: &rootlight_ir::NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    (preparation, include_property, package_relations): (
        &Preparation,
        bool,
        Option<&aliased_imports::PackageRelations>,
    ),
    sites: BindingSites,
    (work, bounded): (&mut ResolutionWorkBudget, bool),
    cancellation: &Cancellation,
) -> Result<(Vec<property::Proof>, SelectedBindings), ResolutionError> {
    let mut selected = SelectedBindings::default();
    if !include_property && !sites.active() && !sites.aliased_import {
        return Ok((Vec::new(), selected));
    }
    let Some(json) = capture.json(cancellation)? else {
        return Ok((Vec::new(), selected));
    };
    if !umd::header(json, capture) {
        return Ok((Vec::new(), selected));
    }
    let (include_property, included, pending) = ObservationWork::new(
        document,
        capture,
        json,
        sites,
        include_property,
        preparation.occurrences.is_some(),
    )
    .reserve(work, bounded)?;
    selected.pending = pending;
    let [
        include_umd,
        include_export_equals,
        include_constructor_alias,
        include_package_globals,
    ] = included;
    let aliased_required = sites
        .aliased_import
        .then(|| {
            aliased_import_work(
                document,
                json,
                preparation.occurrences.is_some(),
                include_property,
                included,
                package_relations.is_some(),
            )
        })
        .flatten();
    let include_aliased = if let Some(required) = aliased_required {
        let admitted = reserve_observation_work(work, Some(required), bounded)?;
        if !admitted {
            selected.pending = selected
                .pending
                .checked_add(required)
                .ok_or(ResolutionError::CountOverflow)?;
        }
        admitted
    } else {
        false
    };
    let include_bindings = include_umd || include_export_equals || include_constructor_alias;
    if !include_property && !include_bindings && !include_package_globals && !include_aliased {
        return Ok((Vec::new(), selected));
    }
    let Some(programs) = program::Frame::build(json, &frame.files, cancellation)? else {
        return Ok((Vec::new(), selected));
    };
    let property = if include_property {
        property::select_with_frame(
            document,
            preparation,
            frame,
            capture,
            &programs,
            cancellation,
        )?
    } else {
        Vec::new()
    };
    let retain = |programs| {
        if sites.retain_alias_admission {
            capture.retain_alias_admission(json, programs);
        }
    };
    let existing_bindings = include_bindings || include_package_globals;
    if !existing_bindings && !include_aliased {
        retain(programs);
        return Ok((property, selected));
    }
    let standalone = if existing_bindings && preparation.occurrences.is_none() {
        Some(SourceOccurrences::build_with_binding_sites(
            &document.occurrences,
            false,
            false,
            include_package_globals,
            include_bindings,
            include_aliased,
            cancellation,
        )?)
    } else {
        None
    };
    let occurrences = preparation.occurrences.as_ref().or(standalone.as_ref());
    let Some(occurrences) = occurrences else {
        selected.aliased_imports = aliased_imports::select(
            document,
            frame,
            capture,
            json,
            &programs.aliases(),
            (package_relations, work),
            cancellation,
        )?;
        return Ok((property, selected));
    };
    let alias_frame = include_aliased.then(|| programs.aliases());
    let watched = if let Some(alias_frame) = &alias_frame {
        Some(aliased_imports::prepare_watches(
            frame,
            json,
            alias_frame,
            cancellation,
        )?)
        .filter(|watched| !watched.is_empty())
    } else {
        None
    };
    let mut aliases = watched.as_ref().map(aliased_imports::Watched::census);
    if let Some(aliases) = &mut aliases {
        aliases.read_shared_occurrences(occurrences, document, cancellation)?;
    }
    let include_related = include_umd || include_constructor_alias || include_package_globals;
    let mut related = BTreeSet::new();
    if include_related || aliases.is_some() {
        let mut project_imports =
            (!preparation.extensions.imports.is_empty()).then(ProjectImports::new);
        for relation in &document.relations {
            cancellation.check()?;
            if let Some(imports) = &mut project_imports {
                index_project_import(relation, &frame.files, &frame.provenance, imports);
            }
            if let Some(aliases) = &mut aliases {
                aliases.observe_relation(relation);
            }
            if include_related {
                for endpoint in [relation.subject, relation.object] {
                    if let RelationEndpoint::Occurrence(id) = endpoint {
                        related.insert(id);
                    }
                }
            }
        }
        selected.project_imports = project_imports;
    }
    if let (Some(watched), Some(aliases), Some(alias_frame)) = (&watched, &aliases, &alias_frame) {
        selected.aliased_imports = aliased_imports::select_from_census(
            frame,
            capture,
            alias_frame,
            watched,
            aliases,
            cancellation,
        )?;
    }
    if include_package_globals {
        selected.package_globals = package_globals::select(
            document,
            frame,
            capture,
            &programs,
            occurrences,
            &related,
            cancellation,
        )?;
    }
    if !include_bindings {
        retain(programs);
        return Ok((property, selected));
    }
    let Some(observations) =
        umd::ObservationFrame::build(document, frame, capture, &programs, occurrences, &related)?
    else {
        retain(programs);
        return Ok((property, selected));
    };
    if include_umd {
        selected.umd =
            umd::select_with_frame(document, frame, capture, &observations, cancellation)?;
    }
    if include_export_equals {
        selected.export_equals = export_equals::select_with_frame(
            document,
            frame,
            capture,
            &observations,
            cancellation,
        )?;
    }
    if include_constructor_alias {
        selected.constructor_alias = umd_constructor_alias::select_with_frame(
            document,
            frame,
            capture,
            &observations,
            cancellation,
        )?;
    }
    retain(programs);
    Ok((property, selected))
}

/// Credits a scan only when a prepared census or another admitted family supplies it.
fn aliased_import_work(
    document: &rootlight_ir::NormalizedIrDocument,
    json: &compiler::CaptureJson,
    prepared_occurrences: bool,
    property: bool,
    [umd, export_equals, constructor_alias, package_globals]: [bool; 4],
    post_package_relations: bool,
) -> Option<usize> {
    let bindings = umd || export_equals || constructor_alias || package_globals;
    let rows = aliased_imports::row_work_with_shared(
        document,
        json,
        aliased_imports::SharedScans {
            occurrences: prepared_occurrences || bindings,
            relations: umd || constructor_alias || package_globals || post_package_relations,
        },
    )?;
    rows.checked_add(if property || bindings {
        0
    } else {
        program::work(json)?
    })
}

fn binding_observation_work(
    document: &rootlight_ir::NormalizedIrDocument,
    capture: &compiler::Capture,
    json: &compiler::CaptureJson,
    sites: BindingSites,
    has_occurrences: bool,
) -> [umd::ObservationWork; 3] {
    [
        sites
            .umd
            .then(|| umd::selection_work(document, capture, json)),
        sites
            .export_equals
            .then(|| export_equals::selection_work(document, capture, json)),
        sites
            .constructor_alias()
            .then(|| umd_constructor_alias::selection_work(document, capture, json)),
    ]
    .map(|work| {
        let mut work = work.flatten().unwrap_or_default();
        if has_occurrences && work.common != 0 {
            work.common -= document.occurrences.len();
        }
        work
    })
}

struct ObservationWork {
    programs: usize,
    property: Option<usize>,
    bindings: [umd::ObservationWork; 4],
}

impl ObservationWork {
    fn new(
        document: &rootlight_ir::NormalizedIrDocument,
        capture: &compiler::Capture,
        json: &compiler::CaptureJson,
        sites: BindingSites,
        include_property: bool,
        has_occurrences: bool,
    ) -> Self {
        let programs = program::work(json);
        let [umd, export_equals, constructors] =
            binding_observation_work(document, capture, json, sites, has_occurrences);
        let package_globals = programs
            .and_then(|common| {
                if !sites.package_global_call {
                    return None;
                }
                let rows =
                    package_globals::row_work(json, json.response["programs"].as_array()?.len())?
                        .checked_add(capture.parents.len())?;
                // Binding families share a complete census before applying any proof.
                let mut common = common.checked_add(document.relations.len())?;
                if !has_occurrences {
                    common = common.checked_add(document.occurrences.len())?;
                }
                Some(umd::ObservationWork { common, rows })
            })
            .unwrap_or_default();
        Self {
            programs: programs.unwrap_or(0),
            property: programs
                .filter(|_| include_property)
                .and_then(|_| property::row_work(json)),
            bindings: [umd, export_equals, constructors, package_globals],
        }
    }

    fn binding_common(&self) -> usize {
        self.bindings
            .iter()
            .map(|estimate| estimate.common)
            .max()
            .unwrap_or(0)
    }

    fn required(&self) -> Result<usize, ResolutionError> {
        let common = self
            .binding_common()
            .max(self.property.map_or(0, |_| self.programs));
        self.bindings
            .iter()
            .try_fold(common, |total, estimate| total.checked_add(estimate.rows))
            .and_then(|total| total.checked_add(self.property.unwrap_or(0)))
            .ok_or(ResolutionError::CountOverflow)
    }

    fn reserve(
        &self,
        work: &mut ResolutionWorkBudget,
        bounded: bool,
    ) -> Result<(bool, [bool; 4], usize), ResolutionError> {
        let required = self.required()?;
        let before = work.consumed();
        let mut include_property = false;
        if let Some(rows) = self.property {
            include_property =
                reserve_observation_work(work, self.programs.checked_add(rows), bounded)?;
        }
        let mut common = self.binding_common();
        if include_property && common != 0 {
            common = common
                .checked_sub(self.programs)
                .ok_or(ResolutionError::CountOverflow)?;
        }
        let mut included = [false; 4];
        // A declined family leaves its common work available to the next family.
        for (estimate, included) in self.bindings.iter().zip(&mut included) {
            if estimate.common != 0
                && reserve_observation_work(work, common.checked_add(estimate.rows), bounded)?
            {
                *included = true;
                common = 0;
            }
        }
        let pending = required
            .checked_sub(work.consumed() - before)
            .ok_or(ResolutionError::CountOverflow)?;
        Ok((include_property, included, pending))
    }
}

fn reserve_observation_work(
    work: &mut ResolutionWorkBudget,
    required: Option<usize>,
    bounded: bool,
) -> Result<bool, ResolutionError> {
    let required = required.ok_or(ResolutionError::CountOverflow)?;
    match work.consume_many(required) {
        Ok(()) => Ok(true),
        Err(_) if bounded => Ok(false),
        Err(error) => Err(error),
    }
}

impl Preparation {
    pub(crate) fn retain_project_imports(&mut self, bindings: &mut SelectedBindings) {
        self.project_imports = bindings.project_imports.take();
    }

    pub(crate) fn admit_bindings(&self, sites: BindingSites) -> BindingSites {
        if self.extensions.chunks.is_empty() {
            BindingSites::default()
        } else {
            sites
        }
    }

    pub(crate) fn build(
        extensions: &[ExtensionEnvelope],
        occurrences: &[OccurrenceRecord],
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_preflight(extensions, occurrences, cancellation, |_| Ok(()))
    }

    pub(crate) fn build_with_preflight(
        extensions: &[ExtensionEnvelope],
        occurrences: &[OccurrenceRecord],
        cancellation: &Cancellation,
        preflight: impl FnOnce(usize) -> Result<(), ResolutionError>,
    ) -> Result<Self, ResolutionError> {
        let extensions = ExtensionPreparation::build(extensions, cancellation)?;
        let needs_occurrences = !extensions.keys.is_empty()
            || !extensions.jsx.is_empty()
            || !extensions.library_keys.is_empty();
        let needs_occurrences = needs_occurrences
            || !extensions.local_keys.is_empty()
            || !extensions.properties.is_empty();
        let required = extensions
            .preparation_work()
            .checked_add(if needs_occurrences {
                occurrences.len()
            } else {
                0
            })
            .ok_or(ResolutionError::CountOverflow)?;
        // Reserve the whole preparation before allocating the source census;
        // a bounded application may stop without visiting every occurrence.
        preflight(required)?;
        let occurrences = if needs_occurrences {
            Some(SourceOccurrences::build_with_binding_sites(
                occurrences,
                !extensions.local_keys.is_empty(),
                !extensions.properties.is_empty(),
                !extensions.chunks.is_empty(),
                !extensions.chunks.is_empty(),
                false,
                cancellation,
            )?)
        } else {
            None
        };
        Ok(Self {
            extensions,
            occurrences,
            project_imports: None,
        })
    }

    pub(crate) fn preparation_work(&self) -> Result<usize, ResolutionError> {
        self.extensions
            .preparation_work()
            .checked_add(
                self.occurrences
                    .as_ref()
                    .map_or(0, SourceOccurrences::preparation_work),
            )
            .ok_or(ResolutionError::CountOverflow)
    }
}

#[cfg(test)]
#[path = "typescript/configuration_tests.rs"]
mod configuration_tests;
#[cfg(test)]
#[path = "typescript/selection_tests.rs"]
mod selection_tests;

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::ResolutionWorkBudget;
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FactId, FileId, SymbolId};
use rootlight_ir::{
    ContainerRef, EntityKind, EntityRecord, ExtensionEnvelope, FileRecord, OccurrenceRecord,
    OccurrenceRole, ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate,
    RelationRecord, SourceRef, SourceSpan,
};

use crate::{
    CandidateExplanation, CompletenessAssumption, RESOLVER_PROVIDER_NAME,
    RESOLVER_PROVIDER_VERSION, ResolutionDecision, ResolutionError, ResolutionExplanation,
    ResolutionOutcome, ResolutionRule, ResolutionSignal, UnresolvedReason,
};

pub(crate) const RULE: &str = "typescript-relative-module-import-v1.indexed_snapshot";
pub(crate) const CONFIGURED_RULE: &str = "typescript-configured-module-import-v1.indexed_snapshot";
pub(crate) const COMPILER_RULE: &str = "typescript-compiler-module-v1.host-selected-programs";
pub(crate) const AMBIENT_PARTIAL_RULE: &str =
    "typescript-compiler-ambient-import-v1.partial-programs";
pub(crate) const COMPILER_KEY_RULE: &str = "typescript-compiler-key-v1.host-selected-programs";
pub(crate) const KEY_REFERENCE: &str = "typescript.computed_source_key.reference";
pub(crate) const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
pub(crate) use keys::KeyProof;
pub(crate) const BUILD_GAP: &str = "typescript-module-import-build-context-unverified";

pub(crate) struct Proof<'a> {
    pub(crate) envelope: &'a ExtensionEnvelope,
    pub(crate) target: &'a EntityRecord,
    pub(crate) target_file: &'a FileRecord,
    pub(crate) configuration: Option<ConfigurationProof>,
    pub(crate) compiler: Option<compiler::Evidence<'a>>,
}

#[derive(Clone)]
pub(crate) struct ConfigurationProof {
    pub(crate) source: rootlight_ir::SourceRef,
    pub(crate) ancestors: Vec<rootlight_ir::SourceRef>,
    pub(crate) context: ContentHash,
}

#[derive(Default)]
pub(crate) struct TypeScriptIndex<'a> {
    imports: BTreeMap<SourceSpan, Option<&'a ExtensionEnvelope>>,
    import_owners: BTreeMap<SourceSpan, SymbolId>,
    project_targets: BTreeMap<SourceSpan, Option<SymbolId>>,
    targets: BTreeMap<SourceSpan, Option<(&'a EntityRecord, &'a FileRecord)>>,
    preparation_work: usize,
    paths: BTreeMap<&'a str, Option<&'a FileRecord>>,
    modules: BTreeMap<FileId, Option<&'a EntityRecord>>,
    configured: BTreeMap<SourceSpan, ConfigurationProof>,
    context: Option<rootlight_ids::ContentHash>,
    compiler: BTreeMap<SourceSpan, Option<compiler::Selection<'a>>>,
    ambient: ambient::Index<'a>,
    keys: BTreeMap<SourceSpan, Option<KeyProof<'a>>>,
}

impl<'a> TypeScriptIndex<'a> {
    pub(crate) fn build(
        files: &BTreeMap<FileId, &'a FileRecord>,
        entities: &BTreeMap<SymbolId, &'a EntityRecord>,
        provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
        extensions: &'a [ExtensionEnvelope],
        source_records: (&[OccurrenceRecord], &[RelationRecord]),
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_source_occurrences(
            files,
            entities,
            provenance,
            extensions,
            source_records,
            None,
            cancellation,
        )
    }

    pub(crate) fn build_with_source_occurrences(
        files: &BTreeMap<FileId, &'a FileRecord>,
        entities: &BTreeMap<SymbolId, &'a EntityRecord>,
        provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
        extensions: &'a [ExtensionEnvelope],
        source_records: (&[OccurrenceRecord], &[RelationRecord]),
        preparation: Option<&Preparation>,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let (occurrences, relations) = source_records;
        let mut index = Self::default();
        if !files.values().any(|file| file.language == "typescript") {
            return Ok(index);
        }
        let local_preparation = if preparation.is_none() {
            Some(Preparation::build(extensions, occurrences, cancellation)?)
        } else {
            None
        };
        let preparation = preparation
            .or(local_preparation.as_ref())
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        preparation.extensions.check_frame(extensions)?;
        if preparation.extensions.imports.is_empty() && preparation.extensions.jsx.is_empty() {
            return Ok(index);
        }
        if local_preparation.is_some() {
            index.charge(preparation.preparation_work()?)?;
        }
        let source_occurrences = preparation.occurrences.as_ref();
        if let Some(source) = source_occurrences {
            source.check_frame(occurrences)?;
        }
        let mut paths = BTreeMap::<&str, Option<&FileRecord>>::new();
        let mut inventory = Vec::new();
        for file in files
            .values()
            .copied()
            .filter(|file| file.language == "typescript")
        {
            cancellation.check()?;
            index.charge(
                1_usize
                    .checked_add(file.path.len().div_ceil(64))
                    .ok_or(ResolutionError::CountOverflow)?,
            )?;
            inventory.extend_from_slice(file.id.as_bytes());
            inventory
                .extend_from_slice(rootlight_ids::content_hash(file.path.as_bytes()).as_bytes());
            inventory.extend_from_slice(file.content_hash.as_bytes());
            paths
                .entry(&file.path)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(file));
        }
        let mut modules = BTreeMap::<FileId, Option<&EntityRecord>>::new();
        let mut ambient_modules = ambient::Modules::new();
        for entity in entities
            .values()
            .copied()
            .filter(|entity| entity.language == "typescript" && entity.kind == EntityKind::Module)
        {
            cancellation.check()?;
            index.charge(1)?;
            inventory.extend_from_slice(entity.id.as_bytes());
            let Some(ContainerRef::File(file)) = entity.container else {
                if !preparation.extensions.chunks.is_empty()
                    && matches!(entity.container, Some(ContainerRef::Entity(_)))
                    && let Some(source) = &entity.evidence.source
                    && files
                        .get(&source.span().file())
                        .is_some_and(|file| ambient::declaration_file(&file.path))
                {
                    index.charge(1)?;
                    ambient_modules
                        .entry((source.span().file(), entity.canonical_name.as_str()))
                        .or_default()
                        .push(entity);
                }
                continue;
            };
            let claim = preparation
                .extensions
                .claims
                .get(&entity.id)
                .and_then(|entry| *entry)
                .map(|witness| {
                    preparation.extensions.get(
                        witness,
                        extensions,
                        rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE,
                    )
                })
                .transpose()?;
            if let Some(claim) = claim {
                index.charge(
                    1_usize
                        .checked_add(claim.payload.len().div_ceil(4096))
                        .ok_or(ResolutionError::CountOverflow)?,
                )?;
            }
            let valid = module_is_current(entity, file, files, provenance)
                || project_module_is_current(entity, file, files, provenance, claim);
            modules
                .entry(file)
                .and_modify(|entry| *entry = None)
                .or_insert(valid.then_some(entity));
        }
        let mut standalone_imports;
        let project_imports = if let Some(imports) = &preparation.project_imports {
            imports
        } else {
            standalone_imports = ProjectImports::new();
            if !preparation.extensions.imports.is_empty() {
                for relation in relations {
                    cancellation.check()?;
                    index.charge(1)?;
                    index_project_import(relation, files, provenance, &mut standalone_imports);
                }
            }
            &standalone_imports
        };
        for envelope in preparation.extensions.records(
            &preparation.extensions.imports,
            extensions,
            rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE,
        )? {
            cancellation.check()?;
            index.charge(
                1_usize
                    .checked_add(envelope.payload.len().div_ceil(4096))
                    .ok_or(ResolutionError::CountOverflow)?,
            )?;
            let Ok(import) = rootlight_ir::decode_typescript_module_import_envelope(envelope)
            else {
                continue;
            };
            let Some(source) = envelope.evidence.source.as_ref() else {
                continue;
            };
            let Some(file) = files.get(&source.span().file()).copied() else {
                continue;
            };
            if import_parser(envelope, file, provenance).is_none() {
                continue;
            }
            if envelope.provenance != file.provenance {
                let Some(Some(owner)) = modules.get(&file.id) else {
                    continue;
                };
                index.import_owners.insert(source.span(), owner.id);
            }
            let span = source.span();
            let mut explicit_targets = BTreeSet::new();
            for (edge_span, targets) in project_imports.range(
                SourceSpan::new(file.id, span.start_byte(), span.start_byte())
                    .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?
                    ..SourceSpan::new(file.id, span.end_byte(), span.end_byte())
                        .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?,
            ) {
                cancellation.check()?;
                index.charge(
                    1_usize
                        .checked_add(targets.len())
                        .ok_or(ResolutionError::CountOverflow)?,
                )?;
                if edge_span.end_byte() <= span.end_byte() {
                    explicit_targets.extend(targets.iter().copied());
                }
            }
            if !explicit_targets.is_empty() {
                index.project_targets.insert(
                    span,
                    explicit_targets
                        .first()
                        .copied()
                        .filter(|_| explicit_targets.len() == 1),
                );
            }
            index
                .imports
                .entry(span)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(envelope));
            index.charge(
                6_usize
                    .checked_add(import.module.len().div_ceil(64))
                    .ok_or(ResolutionError::CountOverflow)?,
            )?;
            let target = relative_candidates(&file.path, &import.module).and_then(|candidates| {
                let mut selected = None;
                for path in candidates {
                    let Some(target_file) = paths.get(path.as_str()) else {
                        continue;
                    };
                    let target_file = (*target_file)?;
                    let Some(Some(module)) = modules.get(&target_file.id) else {
                        return None;
                    };
                    if selected.replace((*module, target_file)).is_some() {
                        return None;
                    }
                }
                selected
            });
            index
                .targets
                .entry(span)
                .and_modify(|entry| *entry = None)
                .or_insert(target);
        }
        index.context = Some(rootlight_ids::content_hash(&inventory));
        index.modules = modules;
        compiler::build(
            &mut index,
            files,
            provenance,
            extensions,
            &preparation.extensions,
            cancellation,
        )?;
        ambient::build(
            &mut index,
            files,
            provenance,
            (occurrences, source_occurrences),
            &ambient_modules,
            extensions,
            &preparation.extensions,
            cancellation,
        )?;
        keys::build(
            &mut index,
            files,
            entities,
            provenance,
            extensions,
            (occurrences, source_occurrences, &preparation.extensions),
            cancellation,
        )?;
        // Configuration uses this same immutable candidate inventory.
        index.paths = paths;
        Ok(index)
    }

    pub(crate) fn configure(
        &mut self,
        files: &BTreeMap<FileId, &'a FileRecord>,
        inputs: &[crate::TypeScriptConfigInput<'_>],
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<(), crate::TypeScriptConfigError> {
        if self.imports.is_empty() {
            return Ok(());
        }
        let configs =
            crate::typescript_config::Configurations::build(files, inputs, work, cancellation)?;
        for (span, envelope) in &self.imports {
            cancellation.check().map_err(ResolutionError::from)?;
            work.consume()?;
            let Some(envelope) = envelope else {
                continue;
            };
            let import = rootlight_ir::decode_typescript_module_import_envelope(envelope)
                .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
            if import.module.starts_with('.') {
                continue;
            }
            let Some(file) = files.get(&span.file()) else {
                continue;
            };
            let selection = configs.select(&file.path, &import.module, work, cancellation)?;
            let (source, ancestors, pattern, candidates) = match selection {
                crate::typescript_config::Selection::Mapped {
                    source,
                    ancestors,
                    pattern,
                    candidates,
                } => (source, ancestors, pattern, candidates),
                crate::typescript_config::Selection::Refused(reason) => {
                    let _ = reason;
                    continue;
                }
                crate::typescript_config::Selection::NoConfig
                | crate::typescript_config::Selection::NoMapping => continue,
            };
            let mut selected = None;
            let mut ambiguous = false;
            for candidate in candidates {
                cancellation.check().map_err(ResolutionError::from)?;
                work.consume()?;
                work.consume_many(
                    candidate
                        .len()
                        .div_ceil(64)
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?,
                )?;
                let Some(paths) = suffix_candidates(candidate, false) else {
                    ambiguous = true;
                    break;
                };
                for path in paths {
                    cancellation.check().map_err(ResolutionError::from)?;
                    work.consume()?;
                    let Some(target) = self.paths.get(path.as_str()) else {
                        continue;
                    };
                    let Some(target) = *target else {
                        ambiguous = true;
                        break;
                    };
                    let Some(Some(module)) = self.modules.get(&target.id) else {
                        ambiguous = true;
                        break;
                    };
                    if selected.replace((*module, target)).is_some() {
                        ambiguous = true;
                        break;
                    }
                }
                if ambiguous {
                    break;
                }
            }
            if ambiguous {
                continue;
            }
            let Some(target) = selected else {
                continue;
            };
            let mut context = Vec::new();
            context
                .try_reserve_exact(64)
                .map_err(|_| crate::TypeScriptConfigError::Limit)?;
            context.extend_from_slice(configs.digest().as_bytes());
            context.extend_from_slice(rootlight_ids::content_hash(pattern.as_bytes()).as_bytes());
            self.configured.insert(
                *span,
                ConfigurationProof {
                    source: source.clone(),
                    ancestors,
                    context: rootlight_ids::content_hash(&context),
                },
            );
            self.targets.insert(*span, Some(target));
        }
        Ok(())
    }

    pub(crate) fn context_digest(&self) -> rootlight_ids::ContentHash {
        self.context
            .unwrap_or_else(|| rootlight_ids::content_hash(b""))
    }

    fn charge(&mut self, count: usize) -> Result<(), ResolutionError> {
        self.preparation_work = self
            .preparation_work
            .checked_add(count)
            .ok_or(ResolutionError::CountOverflow)?;
        Ok(())
    }

    pub(crate) const fn preparation_work(&self) -> usize {
        self.preparation_work
    }

    pub(crate) fn native_envelope(
        &self,
        occurrence: &OccurrenceRecord,
    ) -> Option<&'a ExtensionEnvelope> {
        let envelope = self.source_import(&occurrence.source)?;
        (occurrence.provenance == envelope.provenance
            && occurrence.evidence.source.as_ref() == Some(&occurrence.source)
            && occurrence.confidence.get() == 900
            && self
                .import_owners
                .get(&occurrence.source.span())
                .is_none_or(|owner| occurrence.enclosing == Some(*owner)))
        .then_some(envelope)
    }

    pub(crate) fn source_import(&self, source: &SourceRef) -> Option<&'a ExtensionEnvelope> {
        let envelope = self.imports.get(&source.span()).copied().flatten()?;
        (envelope.evidence.source.as_ref() == Some(source)).then_some(envelope)
    }

    pub(crate) fn proof(&self, occurrence: &OccurrenceRecord) -> Option<Proof<'a>> {
        let envelope = self.native_envelope(occurrence)?;
        if let Some(Some(selected)) = self.compiler.get(&occurrence.source.span()) {
            if self
                .project_targets
                .get(&occurrence.source.span())
                .is_some_and(|target| *target != Some(selected.target.id))
            {
                return None;
            }
            return Some(Proof {
                envelope,
                target: selected.target,
                target_file: selected.file,
                configuration: None,
                compiler: Some(selected.evidence),
            });
        }
        let (target, target_file) = self
            .targets
            .get(&occurrence.source.span())
            .copied()
            .flatten()?;
        if self
            .project_targets
            .get(&occurrence.source.span())
            .is_some_and(|explicit| *explicit != Some(target.id))
        {
            return None;
        }
        Some(Proof {
            envelope,
            target,
            target_file,
            configuration: self.configured.get(&occurrence.source.span()).cloned(),
            compiler: None,
        })
    }

    pub(crate) fn key_proof(&self, occurrence: &OccurrenceRecord) -> Option<&KeyProof<'a>> {
        let proof = self.keys.get(&occurrence.source.span())?.as_ref()?;
        (occurrence.source == proof.reference.source
            && occurrence.role == proof.reference.role
            && occurrence.syntax_kind == KEY_REFERENCE
            && occurrence.enclosing == proof.reference.enclosing
            && occurrence.syntactic_text_hash == proof.reference.syntactic_text_hash)
            .then_some(proof)
    }

    pub(crate) fn resolve_key(&self, occurrence: &OccurrenceRecord) -> ResolutionDecision {
        keys::resolve(self, occurrence)
    }

    pub(crate) fn ambient_partial(
        &self,
        occurrence: &OccurrenceRecord,
    ) -> Option<&ambient::Partial<'a>> {
        let envelope = self.native_envelope(occurrence)?;
        let site = self.ambient.sites.get(&occurrence.source.span())?;
        (envelope.evidence.source.as_ref() == Some(&site.source)
            && !self.project_targets.contains_key(&occurrence.source.span()))
        .then_some(site)
    }

    pub(crate) fn ambient_capture(&self) -> (&[rootlight_ir::FactRef], &[ContentHash]) {
        (&self.ambient.parents, &self.ambient.context)
    }

    pub(crate) fn resolve(&self, occurrence: &OccurrenceRecord) -> ResolutionDecision {
        let confidence =
            rootlight_ir::Confidence::new(900).expect("native module confidence is valid");
        let proof = self.proof(occurrence);
        let partial = proof
            .is_none()
            .then(|| self.ambient_partial(occurrence))
            .flatten();
        let configured = proof
            .as_ref()
            .is_some_and(|proof| proof.configuration.is_some());
        let compiler = proof.as_ref().is_some_and(|proof| proof.compiler.is_some());
        let (outcome, candidates) = match (proof, partial) {
            (Some(proof), _) => (
                ResolutionOutcome::Resolved {
                    symbol: proof.target.id,
                    confidence,
                },
                vec![CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![if compiler {
                        ResolutionSignal::TypeScriptCompilerModule
                    } else if configured {
                        ResolutionSignal::NativeConfiguredModule
                    } else {
                        ResolutionSignal::NativeRelativeModule
                    }],
                    penalties: Vec::new(),
                }],
            ),
            (None, Some(partial)) => partial.outcome(),
            (None, None) => (
                ResolutionOutcome::Unresolved {
                    reason: UnresolvedReason::MissingDependency,
                    confidence: rootlight_ir::Confidence::new(0).expect("zero confidence is valid"),
                },
                Vec::new(),
            ),
        };
        ResolutionDecision {
            occurrence: occurrence.id,
            outcome,
            explanation: ResolutionExplanation {
                rule: if partial.is_some() {
                    ResolutionRule::TypeScriptCompilerAmbientPartial
                } else if compiler {
                    ResolutionRule::TypeScriptCompilerModule
                } else if configured {
                    ResolutionRule::TypeScriptConfiguredModule
                } else {
                    ResolutionRule::TypeScriptRelativeModule
                },
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates,
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![
                    CompletenessAssumption::ValidatedNormalizedDocument,
                    CompletenessAssumption::SingleGeneration,
                    if compiler || partial.is_some() {
                        CompletenessAssumption::HostSelectedCompilerPrograms
                    } else if configured {
                        CompletenessAssumption::IndexedConfiguredModuleSnapshot
                    } else {
                        CompletenessAssumption::IndexedRelativeModuleSnapshot
                    },
                    CompletenessAssumption::NoRepositoryExecution,
                ],
            },
        }
    }
}

fn module_is_current(
    entity: &EntityRecord,
    file: FileId,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    files.get(&file).is_some_and(|file| {
        entity.repository == file.repository
            && entity.generation == file.generation
            && entity.provenance == file.provenance
            && entity.evidence.source == file.evidence.source
            && file.evidence.source.as_ref().is_some_and(|source| {
                source.repository() == file.repository
                    && source.generation() == file.generation
                    && source.content_hash() == file.content_hash
                    && source.span().file() == file.id
                    && source.span().start_byte() == 0
                    && source.span().end_byte() == file.byte_length
            })
            && provenance.get(&file.provenance).is_some_and(|record| {
                record.producer_kind == ProducerKind::Parser && record.language == "typescript"
            })
    })
}

fn current_source(source: &SourceRef, file: &FileRecord) -> bool {
    source.repository() == file.repository
        && source.generation() == file.generation
        && source.content_hash() == file.content_hash
        && source.span().file() == file.id
        && source.span().start_byte() < source.span().end_byte()
        && source.span().end_byte() <= file.byte_length
}

type ProjectImports = BTreeMap<SourceSpan, BTreeSet<SymbolId>>;

fn index_project_import(
    relation: &RelationRecord,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    imports: &mut ProjectImports,
) {
    if relation.predicate == RelationPredicate::Imports
        && let (RelationEndpoint::File(source_file), RelationEndpoint::Entity(target)) =
            (relation.subject, relation.object)
        && let Some(&file) = files.get(&source_file)
        && relation.provenance == file.provenance
        && let Some(source) = relation.evidence.source.as_ref()
        && current_source(source, file)
        && provenance.get(&file.provenance).is_some_and(|record| {
            record.producer_kind == ProducerKind::Derivation && record.language == "typescript"
        })
    {
        imports.entry(source.span()).or_default().insert(target);
    }
}

fn project_module_is_current(
    entity: &EntityRecord,
    file: FileId,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    envelope: Option<&ExtensionEnvelope>,
) -> bool {
    let Some(file) = files.get(&file).copied() else {
        return false;
    };
    let Some(full) = file.evidence.source.as_ref() else {
        return false;
    };
    let Some(record) = provenance.get(&file.provenance).copied() else {
        return false;
    };
    let Some(envelope) = envelope else {
        return false;
    };
    let Ok(claim) = rootlight_ir::decode_symbol_identity_claim_envelope(envelope) else {
        return false;
    };
    let mut container_identity = vec![1];
    container_identity.extend_from_slice(file.id.as_bytes());
    entity.repository == file.repository
        && entity.generation == file.generation
        && entity.provenance == file.provenance
        && entity.tier == rootlight_ir::AnalysisTier::TierB
        && entity.evidence.source.as_ref() == Some(full)
        && entity.canonical_name == file.path
        && entity.display_name == file.path
        && entity.qualified_name == file.path
        && entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
        && full.repository() == file.repository
        && full.generation() == file.generation
        && full.content_hash() == file.content_hash
        && full.span().file() == file.id
        && full.span().start_byte() == 0
        && full.span().end_byte() == file.byte_length
        && record.repository == file.repository
        && record.generation == file.generation
        && record.producer_kind == ProducerKind::Derivation
        && record.language == "typescript"
        && record.tier == rootlight_ir::AnalysisTier::TierB
        && record.rule.as_deref() == Some("rootlight.project-structural.v1")
        && record.input_sources.as_slice() == std::slice::from_ref(full)
        && record.evidence_sources.as_slice() == std::slice::from_ref(full)
        && rootlight_ir::derive_provenance_record_id(record).is_ok_and(|id| id == record.id)
        && envelope.repository == entity.repository
        && envelope.generation == entity.generation
        && envelope.provenance == entity.provenance
        && envelope.evidence.source.as_ref() == Some(full)
        && claim.symbol == entity.id
        && claim.repository == entity.repository
        && claim.language == entity.language
        && claim.kind == EntityKind::Module
        && claim.container == entity.container
        && claim.container_identity == container_identity
        && claim.declared_identity == file.path
        && claim.signature_discriminator.is_empty()
        && claim.build_context_discriminator.as_slice() == record.build_context.digest().as_bytes()
        && claim.derived_symbol() == entity.id
}

pub(crate) fn import_parser(
    envelope: &ExtensionEnvelope,
    file: &FileRecord,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> Option<FactId> {
    let source = envelope.evidence.source.as_ref()?;
    let record = provenance.get(&envelope.provenance).copied()?;
    if file.language != "typescript"
        || !current_source(source, file)
        || envelope.repository != file.repository
        || envelope.generation != file.generation
        || record.producer_kind != ProducerKind::Parser
        || record.language != "typescript"
    {
        return None;
    }
    if envelope.provenance == file.provenance {
        return Some(envelope.provenance);
    }
    // Deep composition changes file ownership; source syntax stays owned by
    // the original parser and must be proved from its unchanged physical input.
    let full = file.evidence.source.as_ref()?;
    (full.repository() == file.repository
        && full.generation() == file.generation
        && full.content_hash() == file.content_hash
        && full.span().file() == file.id
        && full.span().start_byte() == 0
        && full.span().end_byte() == file.byte_length
        && record.repository == file.repository
        && record.generation == file.generation
        && record.tier == rootlight_ir::AnalysisTier::TierD
        && record.input_sources.as_slice() == std::slice::from_ref(full)
        && record.evidence_sources.as_slice() == std::slice::from_ref(full)
        && rootlight_ir::derive_provenance_record_id(record).is_ok_and(|id| id == record.id))
    .then_some(envelope.provenance)
}

pub(crate) fn native_import_witnesses<'a>(
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    extensions: &'a [ExtensionEnvelope],
    cancellation: &Cancellation,
) -> Result<BTreeMap<SourceSpan, Option<&'a ExtensionEnvelope>>, ResolutionError> {
    let mut imports = BTreeMap::new();
    for envelope in extensions {
        cancellation.check()?;
        if envelope.namespace != rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
            || rootlight_ir::decode_typescript_module_import_envelope(envelope).is_err()
        {
            continue;
        }
        let Some(source) = envelope.evidence.source.as_ref() else {
            continue;
        };
        let Some(file) = files.get(&source.span().file()).copied() else {
            continue;
        };
        if import_parser(envelope, file, provenance).is_some() {
            imports
                .entry(source.span())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(envelope));
        }
    }
    Ok(imports)
}

pub(crate) fn native_import(
    occurrence: &OccurrenceRecord,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    occurrence.role == OccurrenceRole::ImportUse
        && occurrence.syntax_kind == "typescript.native_import.import"
        && files
            .get(&occurrence.file)
            .is_some_and(|file| file.language == "typescript")
}

pub(crate) fn compiler_key_reference(
    occurrence: &OccurrenceRecord,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    occurrence.role == OccurrenceRole::Reference
        && occurrence.syntax_kind == KEY_REFERENCE
        && files
            .get(&occurrence.file)
            .is_some_and(|file| file.language == "typescript")
}

/// Returns repository-bounded TypeScript source paths for a relative module specifier.
#[must_use]
pub fn relative_candidates(importer: &str, module: &str) -> Option<Vec<String>> {
    if !(matches!(module, "." | "..") || module.starts_with("./") || module.starts_with("../"))
        || module.contains(['\\', ':', '\0'])
    {
        return None;
    }
    let directory = importer
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    let mut parts = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    for part in module.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    let directory = matches!(module, "." | "..")
        || module.ends_with('/')
        || module.ends_with("/.")
        || module.ends_with("/..");
    suffix_candidates(path, directory)
}

/// Expands a normalized project path into supported TypeScript source files.
#[must_use]
pub fn suffix_candidates(path: String, directory: bool) -> Option<Vec<String>> {
    if directory {
        return Some(
            ["index.ts", "index.tsx", "index.d.ts"]
                .into_iter()
                .map(|name| {
                    if path.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{path}/{name}")
                    }
                })
                .collect(),
        );
    }
    if path.ends_with(".ts") || path.ends_with(".tsx") {
        return Some(vec![path]);
    }
    if path.ends_with(".js")
        || path.ends_with(".jsx")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
    {
        return None;
    }
    Some(
        [
            ".ts",
            ".tsx",
            ".d.ts",
            "/index.ts",
            "/index.tsx",
            "/index.d.ts",
        ]
        .into_iter()
        .map(|suffix| format!("{path}{suffix}"))
        .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_dot_and_dotdot_retain_directory_intent_and_root_boundaries() {
        for (module, equivalent) in [(".", "./"), ("..", "../")] {
            let paths = relative_candidates("packages/types/test.ts", module).unwrap();
            assert_eq!(
                Some(paths.clone()),
                relative_candidates("packages/types/test.ts", equivalent)
            );
            assert!(paths.iter().all(|path| path.contains("/index.")));
        }
        assert_eq!(relative_candidates("root.ts", ".."), None);
        assert_eq!(relative_candidates("root.ts", ".").unwrap()[0], "index.ts");
        for spelling in ["...", ".package", "package", "../..", ".\\", "..\\"] {
            assert_eq!(relative_candidates("root.ts", spelling), None, "{spelling}");
        }
    }

    #[test]
    fn relative_candidates_reject_external_alias_escape_and_javascript_substitution() {
        for module in [
            "magic-string",
            "v3/currentInstance",
            "../../../outside",
            "./a\\b",
            "./C:x",
            "./dep.js",
        ] {
            assert_eq!(
                relative_candidates("src/core/lifecycle.ts", module),
                None,
                "{module}"
            );
        }
        assert_eq!(
            relative_candidates("src/core/lifecycle.ts", "./events.ts"),
            Some(vec!["src/core/events.ts".to_owned()])
        );
        assert_eq!(
            relative_candidates("src/core/lifecycle.ts", "../v3/currentInstance").unwrap()[0],
            "src/v3/currentInstance.ts"
        );
    }
}
