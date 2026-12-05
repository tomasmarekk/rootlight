//! Reanalyze unresolved Python imports with exact source-root providers.
//! Each wave retains the full consumer and provider inputs.

use super::{
    Cancellation, FileId, FirstSliceProjectAnalysisError, FirstSliceProjectAnalysisRequest,
    PROJECT_ADAPTER_PARTITION_CONTEXT_FILES, PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES,
    PROJECT_ADAPTER_PARTITION_SOURCE_BYTES, ProjectPartitionBuffer, ProjectSupplementalPartition,
    project_input_to_wire,
};
use rootlight_adapter_host::python_import_routes;
use rootlight_ir::SourceRef;
use rootlight_service::FirstSliceProjectInput;
use std::collections::{BTreeMap, BTreeSet};

fn wave_fits(
    inputs: &BTreeMap<FileId, &FirstSliceProjectInput<'_>>,
    selected: &BTreeSet<FileId>,
) -> bool {
    selected.len() <= PROJECT_ADAPTER_PARTITION_CONTEXT_FILES
        && selected
            .iter()
            .try_fold(0u64, |bytes, file| {
                let size = u64::try_from(inputs.get(file)?.source().len()).ok()?;
                bytes.checked_add(size)
            })
            .is_some_and(|bytes| bytes <= PROJECT_ADAPTER_PARTITION_SOURCE_BYTES)
}

fn emit_wave(
    request: &FirstSliceProjectAnalysisRequest<'_>,
    inputs: &BTreeMap<FileId, &FirstSliceProjectInput<'_>>,
    selected: &BTreeSet<FileId>,
    base_payload: usize,
    emit: &mut impl FnMut(ProjectSupplementalPartition) -> Result<(), FirstSliceProjectAnalysisError>,
) -> Result<(), FirstSliceProjectAnalysisError> {
    if selected.is_empty() {
        return Ok(());
    }
    let mut ordered = selected.iter().map(|file| inputs[file]).collect::<Vec<_>>();
    ordered.sort_unstable_by(|left, right| left.path().cmp(right.path()));
    let mut buffer = ProjectPartitionBuffer::new(
        base_payload,
        request.context_manifest().len(),
        PROJECT_ADAPTER_PARTITION_CONTEXT_FILES,
    )?;
    for input in ordered {
        if buffer
            .try_push(project_input_to_wire(request, input)?)?
            .is_some()
        {
            return Ok(());
        }
    }
    emit(ProjectSupplementalPartition {
        inputs: buffer.take(),
        prefixes: Vec::new(),
        reexport_fields: None,
    })
}

/// Plan bounded waves from parser-verified, generation-bound unresolved directives.
pub(super) fn for_each_wave(
    request: &FirstSliceProjectAnalysisRequest<'_>,
    sources: &[SourceRef],
    base_payload: usize,
    cancellation: &Cancellation,
    mut emit: impl FnMut(ProjectSupplementalPartition) -> Result<(), FirstSliceProjectAnalysisError>,
) -> Result<(), FirstSliceProjectAnalysisError> {
    let inputs = request
        .inputs()
        .iter()
        .map(|input| (input.file(), input))
        .collect::<BTreeMap<_, _>>();
    let paths = request
        .inputs()
        .iter()
        .map(|input| (input.path(), input))
        .collect::<BTreeMap<_, _>>();
    let mut wave = BTreeSet::new();
    let mut remaining_scan = PROJECT_ADAPTER_PARTITION_SOURCE_BYTES;
    let mut remaining_directives = PROJECT_ADAPTER_PARTITION_CONTEXT_REFERENCES;
    for source in sources {
        cancellation
            .check()
            .map_err(|error| FirstSliceProjectAnalysisError::Cancelled(error.reason()))?;
        if remaining_scan == 0 || remaining_directives == 0 {
            break;
        }
        let span = source.span();
        let consumer = inputs
            .get(&span.file())
            .ok_or(FirstSliceProjectAnalysisError::Identity)?;
        if source.repository() != request.repository()
            || source.generation() != request.generation()
            || source.content_hash() != consumer.content_hash()
        {
            return Err(FirstSliceProjectAnalysisError::Identity);
        }
        let length = span
            .end_byte()
            .checked_sub(span.start_byte())
            .ok_or(FirstSliceProjectAnalysisError::Identity)?;
        if length == 0 || length > remaining_scan {
            continue;
        }
        remaining_scan -= length;
        let start = usize::try_from(span.start_byte())
            .map_err(|_| FirstSliceProjectAnalysisError::Identity)?;
        let end = usize::try_from(span.end_byte())
            .map_err(|_| FirstSliceProjectAnalysisError::Identity)?;
        let bytes = consumer
            .source()
            .get(start..end)
            .ok_or(FirstSliceProjectAnalysisError::Identity)?;
        let Ok(statement) = std::str::from_utf8(bytes) else {
            continue;
        };
        let mut files = BTreeSet::from([consumer.file()]);
        for route in python_import_routes(consumer.path(), statement) {
            if let Some(initializer) = paths.get(route.initializer.as_str()) {
                files.insert(initializer.file());
                if initializer.source().is_empty() {
                    for (package, module) in route.children {
                        if let Some(child) = paths
                            .get(package.as_str())
                            .or_else(|| module.as_deref().and_then(|path| paths.get(path)))
                        {
                            files.insert(child.file());
                        }
                    }
                }
            } else if let Some(provider) = route.module.as_deref().and_then(|path| paths.get(path))
            {
                files.insert(provider.file());
            }
        }
        if files.len() < 2 || !wave_fits(&inputs, &files) {
            continue;
        }
        remaining_directives -= 1;
        let merged = wave.union(&files).copied().collect::<BTreeSet<_>>();
        if wave_fits(&inputs, &merged) {
            wave = merged;
        } else {
            emit_wave(request, &inputs, &wave, base_payload, &mut emit)?;
            wave = files;
        }
    }
    emit_wave(request, &inputs, &wave, base_payload, &mut emit)
}

#[cfg(test)]
mod tests {
    use super::super::durable_test_tempdir;
    use super::*;
    use rootlight_ids::{ContentHash, content_hash};
    use rootlight_ir::SourceSpan;
    use rootlight_runtime::RuntimePaths;
    use rootlight_service::{
        FirstSliceIndexMode, FirstSliceProjectAnalysis, FirstSliceProjectAnalyzer,
        FirstSliceService,
    };
    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    const CONSUMER: &str = "chart/reader.py";
    const IMPORT: &[u8] = b"from . import compass";

    struct Probe(Mutex<Vec<Vec<String>>>);

    impl FirstSliceProjectAnalyzer for Probe {
        fn provider_identity(&self) -> ContentHash {
            content_hash(b"python-import-provider-plan-test")
        }

        fn analyze(
            &self,
            request: FirstSliceProjectAnalysisRequest<'_>,
            cancellation: &Cancellation,
        ) -> Result<FirstSliceProjectAnalysis, FirstSliceProjectAnalysisError> {
            assert_eq!(request.language(), "python");
            let consumer = request
                .inputs()
                .iter()
                .find(|input| input.path() == CONSUMER)
                .unwrap();
            let span = SourceSpan::new(consumer.file(), 0, IMPORT.len() as u64).unwrap();
            let source = SourceRef::new(
                request.repository(),
                request.generation(),
                span,
                consumer.content_hash(),
                None,
            );
            let mut observed = self.0.lock().unwrap();
            for_each_wave(
                &request,
                &[source.clone(), source],
                0,
                cancellation,
                |wave| {
                    assert!(wave.prefixes.is_empty());
                    observed.push(wave.inputs.into_iter().map(|input| input.path).collect());
                    Ok(())
                },
            )?;
            let altered = SourceRef::new(
                request.repository(),
                request.generation(),
                span,
                content_hash(b"different source"),
                None,
            );
            assert!(matches!(
                for_each_wave(&request, &[altered], 0, cancellation, |_| {
                    panic!("a bridge must keep the original consumer bytes")
                }),
                Err(FirstSliceProjectAnalysisError::Identity)
            ));
            Err(FirstSliceProjectAnalysisError::Analysis)
        }
    }

    #[test]
    fn python_import_wave_keeps_one_exact_package_and_its_child() {
        let fixture = durable_test_tempdir();
        for directory in ["chart", "middle", "unrelated"] {
            fs::create_dir(fixture.path().join(directory)).unwrap();
        }
        fs::write(fixture.path().join(CONSUMER), IMPORT).unwrap();
        fs::write(fixture.path().join("chart/__init__.py"), b"").unwrap();
        fs::write(fixture.path().join("chart/compass.py"), b"enabled = True\n").unwrap();
        fs::write(
            fixture.path().join("unrelated/compass.py"),
            b"enabled = False\n",
        )
        .unwrap();
        for index in 0..72 {
            fs::write(
                fixture.path().join(format!("middle/source_{index:03}.py")),
                b"# unrelated\n",
            )
            .unwrap();
        }
        let storage = durable_test_tempdir();
        let paths = RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime"))
            .unwrap();
        paths.prepare_owner().unwrap();
        let cancellation = Cancellation::new();
        let probe = Arc::new(Probe(Mutex::new(Vec::new())));
        let mut service = FirstSliceService::new_durable_with_project_analyzer(
            2,
            paths.state_dir(),
            probe.clone(),
            &cancellation,
        )
        .unwrap();
        service
            .index_repository_with_mode(fixture.path(), FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        assert_eq!(
            *probe.0.lock().unwrap(),
            vec![vec!["chart/__init__.py", "chart/compass.py", CONSUMER]]
        );
    }
}
