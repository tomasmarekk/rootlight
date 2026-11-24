//! Admission for indexed reads while a repository's retained history is loading.
//! Missing in-memory metadata is temporary until that repository's restore ends.

use super::*;

pub(super) fn guard(
    service: &FirstSliceService,
    request: &FirstSliceIpcRequest,
    context: &FirstSliceIpcContext,
    repository: RepositoryId,
    recovery: RepositoryRecoveryState,
) -> Result<(), PublicError> {
    if recovery.phase != RepositoryRecoveryPhase::RetainedHistory
        || source_only::ready(service, request, context)?
    {
        return Ok(());
    }
    let mut pending = None;
    // Check every selected identity before reporting temporary unavailability:
    // a missing history base must not hide a head from another repository.
    for generation in explicit_generations(request)?.into_iter().flatten() {
        context
            .cancellation
            .check()
            .map_err(|cancelled| cancellation_error(cancelled.reason()))?;
        match service.resolve_generation(repository, Some(generation)) {
            Ok(_) => {}
            Err(FirstSliceError::GenerationNotFound) => {
                pending.get_or_insert(generation);
            }
            Err(error) => return Err(service_error(error)),
        }
    }
    if let Some(generation) = pending {
        return Err(recovery_in_progress(
            Some(repository),
            Some(RepositoryRecoveryState {
                generation,
                ..recovery
            }),
            RepositoryRecoveryPhase::RetainedHistory,
        ));
    }
    Ok(())
}

fn explicit_generations(
    request: &FirstSliceIpcRequest,
) -> Result<[Option<GenerationId>; 2], PublicError> {
    let selector = match request {
        FirstSliceIpcRequest::CodeLocate(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::SymbolExplain(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::SourceRead(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::SourceFind(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::CodeOccurrences(request) => {
            let source =
                source_ref_from_wire(request.source.as_ref().ok_or_else(invalid_argument)?)?;
            return Ok([Some(source.generation()), None]);
        }
        FirstSliceIpcRequest::SourceEditorConfig(request) => {
            let source = source_editorconfig::request_source(request)?;
            return Ok([Some(source.generation()), None]);
        }
        FirstSliceIpcRequest::SourceTextPrefixMetadataQuote(request) => {
            return Ok([Some(parse_generation(request.generation.as_ref())?), None]);
        }
        FirstSliceIpcRequest::RepositoryStatus(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::SymbolRelationships(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::FlowTrace(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::ArchitectureCycles(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::CodeDead(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::ArchitectureOverview(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::TestsSelect(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::ChangeImpact(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::PlanChange(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::HistoryCompare(request) => {
            let generation = |revision| match revision {
                ParsedHistoryRevision::Generation(generation) => Some(generation),
                ParsedHistoryRevision::Git(_) => None,
            };
            return Ok([
                generation(parse_history_revision(request.base.as_ref())?),
                generation(parse_history_revision(request.head.as_ref())?),
            ]);
        }
        FirstSliceIpcRequest::QueryAdvanced(request) => request.generation.as_ref(),
        FirstSliceIpcRequest::GraphProjectionOpen(request) => {
            return Ok([Some(parse_generation(request.generation.as_ref())?), None]);
        }
        FirstSliceIpcRequest::RepositoryIndex(_)
        | FirstSliceIpcRequest::RepositoryOperationStatus(_)
        | FirstSliceIpcRequest::RepositoryList(_)
        | FirstSliceIpcRequest::RepositoryCatalogPage(_)
        | FirstSliceIpcRequest::RepositoryCatalogMutation(_)
        | FirstSliceIpcRequest::GraphProjectionPage(_)
        | FirstSliceIpcRequest::GraphProjectionRelease(_) => return Ok([None, None]),
    };
    Ok([parse_generation_selector(selector)?, None])
}
