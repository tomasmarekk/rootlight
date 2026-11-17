//! Streams bounded ECMAScript dependency discovery across initial source partitions.
//! Each wave retains the existing planner quotas and executes before discovery resumes;
//! source-local import cursors prevent a full wave from losing a later dependency.

use super::{
    ADAPTER_NONCE_BYTES, BTreeMap, BTreeSet, Cancellation, EcmascriptBridgeDemand,
    FirstSliceProjectAnalysisError, FirstSliceProjectAnalysisRequest,
    PROJECT_ADAPTER_PARTITION_CONTEXT_FILES, PROJECT_ADAPTER_PARTITION_CONTEXT_WORK,
    ProjectIncludeBridgePlanner, ProjectSupplementalPartition, build_project_analysis_request,
    collect_ecmascript_imports, ecmascript_import_has_runtime_binding,
    project_analysis_request_payload_bytes, project_ecmascript_provider_from_sorted,
    project_include_request_fits, project_module_resolution,
    project_request_include_pair_owned_bytes,
};
use rootlight_service::FirstSliceProjectInput;

#[derive(Clone, Copy)]
enum PairAdmission {
    Consumed,
    NextWave,
}

/// Executes each bounded dependency wave before resuming the next unseen import.
/// Intrinsically unavailable pairs retain primary uncertainty; cancellation and
/// execution errors propagate without authorizing alternate source or mappings.
pub(super) fn for_each_ecmascript_bridge_wave(
    request: &FirstSliceProjectAnalysisRequest<'_>,
    inputs: &[&FirstSliceProjectInput<'_>],
    partitions: &BTreeMap<&str, usize>,
    cancellation: &Cancellation,
    mut emit: impl FnMut(
        Vec<ProjectSupplementalPartition>,
    ) -> Result<(), FirstSliceProjectAnalysisError>,
) -> Result<(), FirstSliceProjectAnalysisError> {
    if !matches!(request.language(), "javascript" | "typescript")
        || inputs
            .windows(2)
            .any(|pair| pair[0].path() >= pair[1].path())
        || inputs
            .iter()
            .any(|input| !partitions.contains_key(input.path()))
    {
        return Err(FirstSliceProjectAnalysisError::Analysis);
    }
    let sizing = build_project_analysis_request(
        request,
        &[1; ADAPTER_NONCE_BYTES],
        &[1; ADAPTER_NONCE_BYTES],
        request.build_context(),
        Vec::new(),
    );
    let resolution = project_module_resolution(request);
    let new_planner = || {
        ProjectIncludeBridgePlanner::new(
            request.context_manifest().len(),
            project_analysis_request_payload_bytes(&sizing),
        )
        .map(|planner| planner.with_module_resolution(resolution.clone()))
    };
    let mut planner = new_planner()?;
    if planner.max_candidates == 0 {
        return Ok(());
    }
    let mut flush = |planner: &mut ProjectIncludeBridgePlanner| {
        cancellation
            .check()
            .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
        let full = std::mem::replace(planner, new_planner()?);
        let bridges = full.finish(cancellation)?;
        if !bridges.is_empty() {
            emit(bridges)?;
        }
        Ok::<_, FirstSliceProjectAnalysisError>(())
    };
    let mut consumers = Vec::new();
    consumers
        .try_reserve_exact(inputs.len())
        .map_err(|_| FirstSliceProjectAnalysisError::Analysis)?;
    consumers.extend_from_slice(inputs);
    consumers.sort_unstable_by(|left, right| {
        left.source()
            .len()
            .cmp(&right.source().len())
            .then_with(|| left.path().cmp(right.path()))
    });
    // The admitted input universe bounds this metadata. Only one consumer's
    // provider identities survive a flush, never a repository-wide pair set.
    for chunk in consumers.chunks(PROJECT_ADAPTER_PARTITION_CONTEXT_WORK) {
        for consumer in chunk {
            cancellation
                .check()
                .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
            let Ok(source) = std::str::from_utf8(consumer.source()) else {
                continue;
            };
            if source.len() > planner.max_exact_bytes {
                continue;
            }
            let mut offset = 0;
            let mut completed_providers = BTreeSet::new();
            while offset < source.len() {
                cancellation
                    .check()
                    .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
                if source.len() > planner.remaining_scan_bytes || planner.remaining_imports == 0 {
                    flush(&mut planner)?;
                }
                if !planner.claim_scan_bytes(source.len()) {
                    return Err(FirstSliceProjectAnalysisError::Analysis);
                }
                let (imports, next_offset) = collect_ecmascript_imports(
                    source,
                    consumer.path(),
                    offset,
                    resolution.as_deref(),
                    planner.remaining_imports,
                    cancellation,
                )?;
                if next_offset <= offset {
                    return Err(FirstSliceProjectAnalysisError::Analysis);
                }
                offset = next_offset;
                // Borrowed import metadata remains live across a wave boundary.
                // Retrying this item does not parse or skip earlier statements.
                for import in imports {
                    if planner.remaining_imports == 0 {
                        flush(&mut planner)?;
                    }
                    planner.remaining_imports -= 1;
                    if !ecmascript_import_has_runtime_binding(import.bindings)
                        || import.occurrence_end.is_none()
                    {
                        continue;
                    }
                    let Some(provider) = project_ecmascript_provider_from_sorted(
                        consumer.path(),
                        import.module,
                        resolution.as_deref(),
                        inputs,
                    )
                    .filter(|provider| provider.path() != consumer.path()) else {
                        continue;
                    };
                    if completed_providers.contains(&provider.file()) {
                        continue;
                    }
                    loop {
                        cancellation.check().map_err(|error| {
                            FirstSliceProjectAnalysisError::Cancelled(error.reason())
                        })?;
                        match planner.consider_wave_pair(
                            request,
                            consumer,
                            provider,
                            EcmascriptBridgeDemand {
                                consumer_source: source,
                                bindings: import.bindings,
                                occurrence_end: import.occurrence_end,
                                demand: import.demand,
                            },
                            cancellation,
                        )? {
                            PairAdmission::NextWave => {
                                flush(&mut planner)?;
                                planner.remaining_imports -= 1;
                            }
                            PairAdmission::Consumed => {
                                if planner
                                    .retained_pairs
                                    .contains(&(consumer.file(), provider.file()))
                                {
                                    completed_providers.insert(provider.file());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        flush(&mut planner)?;
    }
    Ok(())
}

impl ProjectIncludeBridgePlanner {
    fn consider_wave_pair(
        &mut self,
        request: &FirstSliceProjectAnalysisRequest<'_>,
        consumer: &FirstSliceProjectInput<'_>,
        provider: &FirstSliceProjectInput<'_>,
        bridge: EcmascriptBridgeDemand<'_>,
        cancellation: &Cancellation,
    ) -> Result<PairAdmission, FirstSliceProjectAnalysisError> {
        let pair = (consumer.file(), provider.file());
        if self.retained_pairs.contains(&pair) || PROJECT_ADAPTER_PARTITION_CONTEXT_FILES < 2 {
            return Ok(PairAdmission::Consumed);
        }
        let Some(owned_bytes) =
            project_request_include_pair_owned_bytes(request, consumer, provider)
        else {
            return Ok(PairAdmission::Consumed);
        };
        if owned_bytes > self.candidate_byte_limit || self.max_candidates == 0 {
            return Ok(PairAdmission::Consumed);
        }
        // An intrinsic frame refusal must advance the cursor even in an empty
        // wave. Previewing uses the same exact inputs as ordinary admission.
        let consumer_wire = super::project_input_to_wire(request, consumer)?;
        let provider_wire = super::project_input_to_wire(request, provider)?;
        let Some(wire_owned_bytes) =
            super::project_include_pair_owned_bytes(&consumer_wire, &provider_wire)
        else {
            return Ok(PairAdmission::Consumed);
        };
        let owned_bytes = owned_bytes.max(wire_owned_bytes);
        if owned_bytes > self.candidate_byte_limit {
            return Ok(PairAdmission::Consumed);
        }
        if !project_include_request_fits(
            self.base_request_payload_bytes,
            [&consumer_wire, &provider_wire],
        ) {
            return Ok(PairAdmission::Consumed);
        }
        let provider_scan_bytes = if self
            .ecmascript_provider_identifiers
            .contains_key(&provider.file())
            || self.scanned_inputs.contains(&provider.file())
        {
            0
        } else {
            provider.source().len()
        };
        if provider_scan_bytes > self.max_exact_bytes {
            return Ok(PairAdmission::Consumed);
        }
        if self.discovery_exhausted()
            || self.candidates.len() >= self.max_candidates
            || owned_bytes > self.remaining_candidate_bytes
            || provider_scan_bytes > self.remaining_scan_bytes
        {
            return Ok(PairAdmission::NextWave);
        }
        if self.begin_pair_attempt(pair) {
            self.consider_ecmascript_owned_pair(
                pair,
                &consumer_wire,
                &provider_wire,
                bridge,
                cancellation,
                owned_bytes,
            )?;
        }
        Ok(PairAdmission::Consumed)
    }
}
