//! Schedules exact TypeScript re-export context under the existing supplemental limits.
//! Native export semantics stay in the project worker. An omitted route cannot
//! acquire authority from the smaller worker inventory.

use super::*;

struct Routes<'a> {
    input: rootlight_service::FirstSliceProjectInput<'a>,
    routes: &'a [rootlight_service::TypeScriptModuleRoute<'a>],
    import_closure: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FieldKind {
    Import,
    AuthoredExport,
}

pub(super) struct Fields {
    pub(super) kind: FieldKind,
    pub(super) statements: Vec<SourceSpan>,
}

impl Fields {
    pub(super) fn observe(&self, outcome: &str, document: Option<&NormalizedIrDocument>) {
        use std::io::Write as _;

        if std::env::var_os(PROJECT_WORKER_DIAGNOSTICS_ENV).as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            return;
        }
        let Some(consumer) = self.statements.first() else {
            return;
        };
        let counts = document.map(|document| {
            let resolved = document
                .occurrences
                .iter()
                .filter(|site| matches!(site.target, OccurrenceTarget::Resolved { .. }))
                .count();
            (document.occurrences.len(), resolved)
        });
        let kind = match self.kind {
            FieldKind::Import => "import",
            FieldKind::AuthoredExport => "authored_export",
        };
        let Ok(mut line) = serde_json::to_vec(&serde_json::json!({
            "schema": "rootlight.typescript-reexport-bridge/1",
            "consumer": consumer.file().to_string(),
            "first_statement_byte": consumer.start_byte(),
            "statement_count": self.statements.len(),
            "fields": counts.map(|(fields, _)| fields),
            "resolved_fields": counts.map(|(_, resolved)| resolved),
            "kind": kind,
            "outcome": outcome,
        })) else {
            return;
        };
        line.push(b'\n');
        let _ = io::stderr().lock().write_all(&line);
    }
}

impl FieldKind {
    fn admits(self, routes: &Routes<'_>) -> bool {
        self == Self::AuthoredExport || routes.import_closure
    }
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
    unresolved: Option<&BTreeMap<FileId, BTreeSet<SourceSpan>>>,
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
        if let Some(routes) = request.typescript_authored_export_routes(input) {
            facts.insert(
                input.file(),
                Routes {
                    input: *input,
                    routes,
                    import_closure: request.typescript_module_routes(input).is_some(),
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
    let candidates = [FieldKind::Import, FieldKind::AuthoredExport]
        .into_iter()
        .flat_map(|kind| inputs.iter().map(move |&input| (kind, input)));
    for (kind, consumer) in candidates {
        let needed = if kind == FieldKind::Import {
            if let Some(unresolved) = unresolved {
                let Some(sites) = unresolved.get(&consumer.file()) else {
                    continue;
                };
                Some(sites)
            } else {
                None
            }
        } else {
            None
        };
        let Some(current) = facts
            .get(&consumer.file())
            .filter(|routes| kind.admits(routes))
        else {
            continue;
        };
        let mut roots = BTreeMap::<FileId, Vec<SourceSpan>>::new();
        for route in current.routes {
            let span = match kind {
                FieldKind::Import => route.import,
                FieldKind::AuthoredExport => route.named_export,
            };
            let Some(span) = span else {
                continue;
            };
            if needed.is_some_and(|sites| {
                !sites.iter().any(|site| {
                    site.start_byte() >= span.start_byte() && site.end_byte() <= span.end_byte()
                })
            }) {
                continue;
            }
            let provider = match full_target(consumer, route.module, &mut work) {
                Ok(Some(provider)) => provider,
                Ok(None) => continue,
                Err(stop) => return stop,
            };
            if provider == consumer.file()
                || !facts.get(&provider).is_some_and(|file| {
                    kind.admits(file)
                        && (kind == FieldKind::AuthoredExport
                            || file.routes.iter().any(|route| route.import.is_none()))
                })
            {
                continue;
            }
            // One authored worker checks the consumer's entire remote export closure.
            let key = if kind == FieldKind::AuthoredExport {
                roots.keys().next().copied().unwrap_or(provider)
            } else {
                provider
            };
            let spans = roots.entry(key).or_default();
            spans
                .try_reserve(1)
                .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
            spans.push(span);
        }
        for (provider, statements) in roots {
            if remaining_bridges == 0 {
                return Ok(());
            }
            let mut selected = BTreeSet::from([consumer.file(), provider]);
            let mut pending = vec![provider];
            if kind == FieldKind::AuthoredExport {
                pending.push(consumer.file());
            }
            let mut closed = true;
            let mut provider_reexports_consumer = false;
            while let Some(file) = pending.pop() {
                let Some(Routes { input, routes, .. }) =
                    facts.get(&file).filter(|routes| kind.admits(routes))
                else {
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
                    provider_reexports_consumer |= target == consumer.file();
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
            if !closed || (kind == FieldKind::Import && selected.len() < 3) {
                continue;
            }
            let Some(mut members) = selected
                .iter()
                .map(|file| facts.get(file).filter(|routes| kind.admits(routes)))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            members.sort_unstable_by_key(|file| file.input.path());
            if needed.is_none()
                && members.iter().all(|file| {
                    primary.files[&file.input.file()] == primary.files[&consumer.file()]
                })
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
                    // Import recovery publishes only the selected inbound fields.
                    // A consumer's own export work cannot affect the provider unless
                    // a re-export path reaches it, in which case closure is required.
                    if kind == FieldKind::Import
                        && !provider_reexports_consumer
                        && file.input.file() == consumer.file()
                        && subset.is_empty()
                        && full.is_some_and(|target| !selected.contains(&target))
                    {
                        continue;
                    }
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
                reexport_fields: Some(Fields { kind, statements }),
            })?;
        }
    }
    Ok(())
}

pub(super) fn retain_fields(document: &mut NormalizedIrDocument, fields: &Fields) {
    document.occurrences.retain(|occurrence| {
        let span = occurrence.source.span();
        let supported = match fields.kind {
            FieldKind::Import => {
                occurrence.syntax_kind == "typescript.import_name.reference"
                    && matches!(
                        occurrence.role,
                        OccurrenceRole::Reference | OccurrenceRole::ImportUse
                    )
            }
            FieldKind::AuthoredExport => {
                occurrence.role == OccurrenceRole::Reference
                    && occurrence.syntax_kind == "typescript.export_name.reference"
            }
        };
        supported
            && fields
                .statements
                .partition_point(|site| site.start_byte() <= span.start_byte())
                .checked_sub(1)
                .and_then(|index| fields.statements.get(index))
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
