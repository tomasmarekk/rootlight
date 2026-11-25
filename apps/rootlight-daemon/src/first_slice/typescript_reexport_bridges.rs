//! Schedules exact TypeScript re-export context under the existing supplemental limits.
//! Native export semantics stay in the project worker. An omitted route cannot
//! acquire authority from the smaller worker inventory.

use super::*;

struct Routes<'a> {
    input: rootlight_service::FirstSliceProjectInput<'a>,
    routes: &'a [rootlight_service::TypeScriptModuleRoute<'a>],
}

/// Records the worker batches accepted as primary coverage after adaptive splitting.
#[derive(Default)]
pub(super) struct PrimaryPartitions {
    files: BTreeMap<FileId, usize>,
    next: usize,
}

impl PrimaryPartitions {
    /// Supplemental execution may revisit files without changing their primary coverage.
    pub(super) fn record(
        &mut self,
        role: ProjectPartitionRole,
        inputs: &[adapter::ProjectInput],
    ) -> Result<(), FirstSliceProjectAnalysisError> {
        if matches!(role, ProjectPartitionRole::Supplemental) {
            return Ok(());
        }
        if inputs.is_empty() {
            return Err(FirstSliceProjectAnalysisError::Analysis);
        }
        for input in inputs {
            let file = adapter_project_input_file_id(input)?;
            if self.files.insert(file, self.next).is_some() {
                return Err(FirstSliceProjectAnalysisError::Identity);
            }
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or(FirstSliceProjectAnalysisError::Analysis)?;
        Ok(())
    }
}

pub(super) fn for_each_bridge<'a>(
    request: &FirstSliceProjectAnalysisRequest<'a>,
    inputs: &[&rootlight_service::FirstSliceProjectInput<'a>],
    primary: &PrimaryPartitions,
    base_payload_bytes: usize,
    cancellation: &Cancellation,
    mut execute: impl FnMut(ProjectSupplementalPartition) -> Result<(), FirstSliceProjectAnalysisError>,
) -> Result<(), FirstSliceProjectAnalysisError> {
    if request.language() != "typescript"
        || inputs.len() > PROJECT_ADAPTER_PARTITION_CONTEXT_WORK
        || primary.files.len() != inputs.len()
    {
        return Ok(());
    }
    let Some(resolution) = project_module_resolution(request) else {
        return Ok(());
    };
    let limits =
        ProjectIncludeBridgePlanner::new(request.context_manifest().len(), base_payload_bytes)?;
    if limits.max_candidates == 0 {
        return Ok(());
    }
    let mut facts = BTreeMap::new();
    for &input in inputs {
        cancellation
            .check()
            .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
        if !primary.files.contains_key(&input.file()) {
            return Ok(());
        }
        if let Some(routes) = request.typescript_module_routes(input) {
            facts.insert(
                input.file(),
                Routes {
                    input: *input,
                    routes,
                },
            );
        }
    }
    let mut work = PROJECT_ADAPTER_PARTITION_CONTEXT_WORK
        .saturating_mul(PROJECT_ADAPTER_PARTITION_CONTEXT_FILES);
    let charge = |work: &mut usize, path_count: usize| {
        cancellation
            .check()
            .map_err(|e| Err(FirstSliceProjectAnalysisError::Cancelled(e.reason())))?;
        let Some(remaining) = work.checked_sub(path_count) else {
            return Err(Ok(()));
        };
        *work = remaining;
        Ok(())
    };
    let paths = inputs.iter().map(|input| (input.file(), input.path()));
    let mut selections = BTreeMap::new();
    let mut full_target = |input: &rootlight_service::FirstSliceProjectInput<'a>,
                           module: &'a str,
                           work: &mut usize| {
        cancellation
            .check()
            .map_err(|error| Err(FirstSliceProjectAnalysisError::Cancelled(error.reason())))?;
        let key = (input.file(), module);
        if let Some(&target) = selections.get(&key) {
            return Ok(target);
        }
        let targets =
            resolution.typescript_native_targets(input.path(), module, paths.clone(), || {
                charge(work, inputs.len())
            })?;
        let target = match targets.as_slice() {
            [target] => Some(*target),
            _ => None,
        };
        selections.insert(key, target);
        Ok(target)
    };
    let mut remaining_bridges = limits.max_candidates;
    for &consumer in inputs {
        let Some(current) = facts.get(&consumer.file()) else {
            continue;
        };
        let mut roots = BTreeMap::<FileId, Vec<SourceSpan>>::new();
        for route in current.routes {
            let Some(span) = route.import else {
                continue;
            };
            let provider = match full_target(consumer, route.module, &mut work) {
                Ok(Some(provider)) => provider,
                Ok(None) => continue,
                Err(stop) => return stop,
            };
            if provider == consumer.file()
                || !facts
                    .get(&provider)
                    .is_some_and(|file| file.routes.iter().any(|route| route.import.is_none()))
            {
                continue;
            }
            let spans = roots.entry(provider).or_default();
            spans
                .try_reserve(1)
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
            spans.push(span);
        }
        for (provider, import_sites) in roots {
            if remaining_bridges == 0 {
                return Ok(());
            }
            let mut selected = BTreeSet::from([consumer.file(), provider]);
            let mut pending = vec![provider];
            let mut closed = true;
            while let Some(file) = pending.pop() {
                let Some(Routes { input, routes }) = facts.get(&file) else {
                    closed = false;
                    break;
                };
                for route in routes.iter().filter(|route| route.import.is_none()) {
                    let target = match full_target(input, route.module, &mut work) {
                        Ok(Some(target)) => target,
                        Ok(None) => {
                            closed = false;
                            break;
                        }
                        Err(stop) => return stop,
                    };
                    if !selected.contains(&target) {
                        if selected.len() == PROJECT_ADAPTER_PARTITION_CONTEXT_FILES {
                            closed = false;
                            break;
                        }
                        selected.insert(target);
                        pending.push(target);
                    }
                }
                if !closed {
                    break;
                }
            }
            if !closed || selected.len() < 3 {
                continue;
            }
            let Some(mut members) = selected
                .iter()
                .map(|file| facts.get(file))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            members.sort_unstable_by_key(|file| file.input.path());
            if members
                .iter()
                .all(|file| primary.files[&file.input.file()] == primary.files[&consumer.file()])
            {
                continue;
            }
            let Some(source_bytes) = members.iter().try_fold(0_usize, |bytes, file| {
                bytes.checked_add(file.input.source().len())
            }) else {
                continue;
            };
            let Some(owned_bytes) = members.iter().try_fold(0_usize, |bytes, file| {
                bytes.checked_add(project_request_input_owned_bytes(request, &file.input)?)
            }) else {
                continue;
            };
            if source_bytes > limits.max_exact_bytes || owned_bytes > limits.candidate_byte_limit {
                continue;
            }
            let sparse_paths = members
                .iter()
                .map(|file| (file.input.file(), file.input.path()));
            'check: for file in &members {
                for route in file.routes {
                    let subset = match resolution.typescript_native_targets(
                        file.input.path(),
                        route.module,
                        sparse_paths.clone(),
                        || charge(&mut work, members.len()),
                    ) {
                        Ok(targets) => targets,
                        Err(stop) => return stop,
                    };
                    if subset.is_empty() && route.import.is_some() {
                        continue;
                    }
                    let full = match full_target(&file.input, route.module, &mut work) {
                        Ok(targets) => targets,
                        Err(stop) => return stop,
                    };
                    if !matches!(subset.as_slice(), [target] if Some(*target) == full) {
                        closed = false;
                        break 'check;
                    }
                }
            }
            if !closed {
                continue;
            }
            let wire = members
                .iter()
                .map(|file| project_input_to_wire(request, &file.input))
                .collect::<Result<Vec<_>, _>>()?;
            if !project_include_request_fits(base_payload_bytes, &wire) {
                continue;
            }
            remaining_bridges -= 1;
            execute(ProjectSupplementalPartition {
                inputs: wire,
                prefixes: Vec::new(),
                import_sites: Some(import_sites),
            })?;
        }
    }
    Ok(())
}

pub(super) fn retain_import_fields(document: &mut NormalizedIrDocument, sites: &[SourceSpan]) {
    document.occurrences.retain(|occurrence| {
        let span = occurrence.source.span();
        occurrence.syntax_kind == "typescript.import_name.reference"
            && matches!(
                occurrence.role,
                OccurrenceRole::Reference | OccurrenceRole::ImportUse
            )
            && sites
                .partition_point(|site| site.start_byte() <= span.start_byte())
                .checked_sub(1)
                .and_then(|index| sites.get(index))
                .is_some_and(|site| {
                    site.file() == span.file() && span.end_byte() <= site.end_byte()
                })
    });
    let kept = document
        .occurrences
        .iter()
        .map(|occurrence| occurrence.id)
        .collect::<BTreeSet<_>>();
    document.relations.retain(|relation| {
        relation.predicate == RelationPredicate::RefersTo
            && matches!(relation.subject, rootlight_ir::RelationEndpoint::Occurrence(id) if kept.contains(&id))
    });
}
