//! Resolve a physical file's settings from one retained generation.
//! Directory observations authorize which stored configuration bodies to read.

use std::{ffi::OsStr, io, time::Instant};

use rootlight_cancel::Cancellation;
use rootlight_discovery::{
    EditorConfigObservation, EditorConfigUnavailable as DiscoveryUnavailable,
};
use rootlight_ids::FileId;
use rootlight_ir::{FileRecord, SourceMappingKind, SourceRef, SourceSpan};
use rootlight_query::{
    RepositoryDataTrust,
    editorconfig::{
        EditorConfigAncestor, EditorConfigBoundary, EditorConfigGeneration, EditorConfigSettings,
        EditorConfigSlot, EditorConfigUnavailable, EditorConfigUnknown, editorconfig_has_root_stop,
        evaluate_editorconfig,
    },
};
use rootlight_storage::{GenerationMetadata, GenerationSnapshot};
use rootlight_vfs::{RelativePath, SourceSnapshot};
use serde::Serialize;

use crate::{FirstSliceBudget, FirstSliceError, FirstSliceService, check_cancellation};

/// Effective settings or a bounded reason why the selected source is undecidable.
#[derive(Debug, Serialize)]
pub struct SourceEditorConfigResult {
    /// Exact full-file selector for the target, independent of config witnesses.
    pub source: SourceRef,
    /// Repository-relative display path of the physical target.
    pub path: String,
    /// Effective settings or a closed uncertainty state.
    pub outcome: SourceEditorConfigOutcome,
    /// Paths, keys and values are repository data.
    pub trust: RepositoryDataTrust,
}

/// Completeness of the effective EditorConfig result.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceEditorConfigOutcome {
    /// The sealed inputs prove the returned cascade.
    Effective {
        /// Winning settings and the declarations that justify them.
        settings: Box<EditorConfigSettings>,
    },
    /// One or more inputs needed for the cascade could not be proved.
    Unknown {
        /// Why this generation cannot establish its target's settings.
        reason: SourceEditorConfigUnknown,
    },
}

/// Stable uncertainty for a successful query of a valid whole-file selector.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "snake_case")]
pub enum SourceEditorConfigUnknown {
    /// The generation predates retained directory observations.
    UnobservedAncestry,
    /// The evaluation reached an unsupported or unavailable applicable input.
    Evaluation(EditorConfigUnknown),
}

enum ConfigSlot {
    Absent,
    Unavailable(EditorConfigUnavailable),
    Present(Box<RetainedConfig>),
}

struct RetainedConfig {
    reference: SourceRef,
    snapshot: SourceSnapshot,
}

struct SettingsWork<'a> {
    budget: FirstSliceBudget,
    started: Instant,
    cancellation: &'a Cancellation,
    rows: u64,
    files: usize,
    input_bytes: u64,
}

impl SettingsWork<'_> {
    fn check(&self) -> Result<(), FirstSliceError> {
        check_cancellation(self.cancellation)?;
        if self.started.elapsed() >= self.budget.query().max_duration() {
            return Err(FirstSliceError::BudgetExceeded);
        }
        Ok(())
    }

    fn charge_rows(&mut self, count: u64) -> Result<(), FirstSliceError> {
        self.check()?;
        self.rows = self
            .rows
            .checked_add(count)
            .ok_or(FirstSliceError::Limits)?;
        if self.rows > self.budget.query().max_rows() {
            return Err(FirstSliceError::BudgetExceeded);
        }
        Ok(())
    }

    fn admit_config(&mut self, byte_length: u64) -> Result<(), FirstSliceError> {
        self.check()?;
        let source = self.budget.source();
        let source_bytes = u64::try_from(source.max_source_bytes)
            .map_err(|_| FirstSliceError::Limits)?
            .min(source.max_snapshot_bytes)
            .min(source.max_verified_bytes)
            .min(self.budget.query().max_memory_bytes());
        self.files = self.files.checked_add(1).ok_or(FirstSliceError::Limits)?;
        self.input_bytes = self
            .input_bytes
            .checked_add(byte_length)
            .ok_or(FirstSliceError::Limits)?;
        if self.files > source.max_selectors || self.input_bytes > source_bytes {
            return Err(FirstSliceError::BudgetExceeded);
        }
        Ok(())
    }
}

impl FirstSliceService {
    /// Queries the effective EditorConfig cascade for one immutable physical file.
    ///
    /// A missing ancestry witness is explicit uncertainty. The query never
    /// reads live source or claims that a repository boundary is a filesystem root.
    ///
    /// # Errors
    /// Returns an error for an invalid selector, failed source authentication,
    /// an unavailable generation, cancellation, or a caller budget cutoff.
    pub fn source_editorconfig(
        &self,
        source: &SourceRef,
        budget: FirstSliceBudget,
        cancellation: &Cancellation,
    ) -> Result<SourceEditorConfigResult, FirstSliceError> {
        let mut work = SettingsWork {
            budget,
            started: Instant::now(),
            cancellation,
            rows: 0,
            files: 0,
            input_bytes: 0,
        };
        work.check()?;
        let file = source.span().file();
        if let Some(lease) = self.source_only_lease(source.generation(), cancellation)? {
            if lease.authority.origin(file).is_some() {
                return Err(FirstSliceError::Source);
            }
            return self.evaluate_retained_editorconfig(
                source,
                lease.authority.metadata(),
                &mut work,
                |id| lease.authority.find_file(id),
            );
        }
        // Exact source reads distinguish a retired generation from a missing query result.
        self.generation_metadata(source.generation())?;
        let lease = self.generation_lease(source.generation(), cancellation)?;
        let snapshot = lease.generation();
        require_physical_target(snapshot, file, &mut work)?;
        self.evaluate_retained_editorconfig(source, snapshot.metadata(), &mut work, |id| {
            snapshot.find_file(id)
        })
    }

    fn evaluate_retained_editorconfig<'generation>(
        &self,
        source: &SourceRef,
        metadata: GenerationMetadata,
        work: &mut SettingsWork<'_>,
        find_file: impl Fn(FileId) -> Option<&'generation FileRecord>,
    ) -> Result<SourceEditorConfigResult, FirstSliceError> {
        work.charge_rows(1)?;
        if source.repository() != metadata.repository()
            || source.generation() != metadata.generation()
        {
            return Err(FirstSliceError::GenerationMismatch);
        }
        let record = find_file(source.span().file()).ok_or(FirstSliceError::Source)?;
        let target_source = whole_file_reference(record)?;
        if source.span() != target_source.span()
            || source.content_hash() != target_source.content_hash()
        {
            return Err(FirstSliceError::GenerationMismatch);
        }
        let path = file_locator(record)?;
        if path.as_str() != record.path {
            return Err(FirstSliceError::CatalogCorrupt);
        }
        let legacy = SourceEditorConfigOutcome::Unknown {
            reason: SourceEditorConfigUnknown::UnobservedAncestry,
        };
        let outcome = if let Some(durable) = &self.durable {
            durable.with_editorconfig_evidence(metadata, work.cancellation, |evidence| {
                let Some(evidence) = evidence else {
                    return Ok(legacy);
                };
                let generation = EditorConfigGeneration {
                    repository: metadata.repository(),
                    generation: metadata.generation(),
                };
                let mut slots = Vec::new();
                let ancestry = evidence
                    .ancestry(&path)
                    .zip(path.ancestor_identity_prefixes());
                let mut stopped = false;
                for ((directory, observed), identity) in
                    ancestry.collect::<Vec<_>>().into_iter().rev()
                {
                    work.charge_rows(1)?;
                    let slot = if stopped {
                        ConfigSlot::Unavailable(EditorConfigUnavailable::Unobserved)
                    } else if let EditorConfigObservation::Admitted { file, content_hash } =
                        observed
                    {
                        let record = find_file(file).ok_or(FirstSliceError::CatalogCorrupt)?;
                        let config = file_locator(record)?;
                        if record.content_hash != content_hash
                            || config.file_name() != OsStr::new(".editorconfig")
                            || config.ancestor_identity_prefixes().last() != Some(identity)
                        {
                            return Err(FirstSliceError::CatalogCorrupt);
                        }
                        work.admit_config(record.byte_length)?;
                        let snapshot = durable.read_source(
                            generation.repository,
                            generation.generation,
                            record,
                            work.cancellation,
                        )?;
                        stopped = editorconfig_has_root_stop(snapshot.content());
                        ConfigSlot::Present(Box::new(RetainedConfig {
                            reference: whole_file_reference(record)?,
                            snapshot,
                        }))
                    } else {
                        let slot = unbacked_slot(observed)?;
                        stopped = matches!(slot, ConfigSlot::Unavailable(_));
                        slot
                    };
                    slots.push((directory, slot));
                }
                let inputs = slots
                    .iter()
                    .rev()
                    .map(|(directory, slot)| EditorConfigAncestor {
                        directory,
                        slot: match slot {
                            ConfigSlot::Absent => EditorConfigSlot::Absent,
                            ConfigSlot::Unavailable(reason) => {
                                EditorConfigSlot::Unavailable(*reason)
                            }
                            ConfigSlot::Present(config) => EditorConfigSlot::Present {
                                path: config.snapshot.path(),
                                source: &config.reference,
                                bytes: config.snapshot.content(),
                            },
                        },
                    })
                    .collect::<Vec<_>>();
                work.check()?;
                match evaluate_editorconfig(
                    &path,
                    generation,
                    &inputs,
                    EditorConfigBoundary::RepositoryRoot,
                ) {
                    Ok(settings) => {
                        let results = u64::try_from(settings.properties.len())
                            .map_err(|_| FirstSliceError::Limits)?;
                        if results > work.budget.query().max_results() {
                            return Err(FirstSliceError::BudgetExceeded);
                        }
                        Ok(SourceEditorConfigOutcome::Effective {
                            settings: Box::new(settings),
                        })
                    }
                    Err(reason) => Ok(SourceEditorConfigOutcome::Unknown {
                        reason: SourceEditorConfigUnknown::Evaluation(reason),
                    }),
                }
            })?
        } else {
            legacy
        };
        let result = SourceEditorConfigResult {
            source: target_source,
            path: record.path.clone(),
            outcome,
            trust: RepositoryDataTrust::UntrustedRepositoryData,
        };
        let query = work.budget.query();
        let mut counter = OutputLimit(query.max_json_bytes().min(query.max_tokens()));
        let serialized = serde_json::to_writer(&mut counter, &result);
        work.check()?;
        serialized.map_err(|error| {
            if error.is_io() {
                FirstSliceError::BudgetExceeded
            } else {
                FirstSliceError::Query
            }
        })?;
        Ok(result)
    }
}

struct OutputLimit(u64);

impl io::Write for OutputLimit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len() as u64)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn require_physical_target(
    snapshot: &GenerationSnapshot,
    file: FileId,
    work: &mut SettingsWork<'_>,
) -> Result<(), FirstSliceError> {
    if !snapshot.has_extraction_origin_records() {
        return Ok(());
    }
    for mapping in &snapshot.document().source_mappings {
        work.charge_rows(1)?;
        if mapping.kind == SourceMappingKind::ExtractedFromContainer
            && mapping.from.span().file() == file
        {
            return Err(FirstSliceError::Source);
        }
    }
    for extension in &snapshot.document().extensions {
        work.charge_rows(1)?;
        if extension.namespace == rootlight_ir::AGGREGATE_SOURCE_ORIGIN_NAMESPACE {
            let (derived, _) = rootlight_ir::decode_aggregate_source_origin_envelope(extension)
                .map_err(|_| FirstSliceError::CatalogCorrupt)?;
            if derived.span().file() == file {
                return Err(FirstSliceError::Source);
            }
        }
    }
    Ok(())
}

fn file_locator(record: &FileRecord) -> Result<RelativePath, FirstSliceError> {
    let locator = record
        .path_locator
        .as_ref()
        .ok_or(FirstSliceError::Source)?;
    RelativePath::from_locator(locator).map_err(|_| FirstSliceError::CatalogCorrupt)
}

fn whole_file_reference(record: &FileRecord) -> Result<SourceRef, FirstSliceError> {
    let span = SourceSpan::new(record.id, 0, record.byte_length)
        .map_err(|_| FirstSliceError::CatalogCorrupt)?;
    Ok(SourceRef::new(
        record.repository,
        record.generation,
        span,
        record.content_hash,
        None,
    ))
}

fn unbacked_slot(observed: EditorConfigObservation) -> Result<ConfigSlot, FirstSliceError> {
    let reason = match observed {
        EditorConfigObservation::Absent => return Ok(ConfigSlot::Absent),
        EditorConfigObservation::Unobserved => EditorConfigUnavailable::Unobserved,
        EditorConfigObservation::Unavailable(reason) => match reason {
            DiscoveryUnavailable::Excluded => EditorConfigUnavailable::Excluded,
            DiscoveryUnavailable::Link => EditorConfigUnavailable::Link,
            DiscoveryUnavailable::NonRegular => EditorConfigUnavailable::NonRegular,
            DiscoveryUnavailable::Oversized => EditorConfigUnavailable::Oversized,
            DiscoveryUnavailable::Unreadable => EditorConfigUnavailable::Unreadable,
            DiscoveryUnavailable::NotAdmitted => EditorConfigUnavailable::NotAdmitted,
        },
        EditorConfigObservation::Admitted { .. } => return Err(FirstSliceError::CatalogCorrupt),
    };
    Ok(ConfigSlot::Unavailable(reason))
}

#[cfg(test)]
mod tests {
    use std::{fs, num::NonZeroU32};

    use rootlight_ids::{GenerationId, RepositoryId, content_hash};
    use rootlight_query::editorconfig::{EditorConfigDerivation, EditorConfigValue};
    use rootlight_runtime::RuntimePaths;

    use super::*;

    const ROOT: &[u8] = b"root = true\n[*]\nindent_size = 2\n";
    const INITIAL: &[u8] = b"[*]\nindent_size = 4\n";
    const EDITED: &[u8] = b"[*]\nindent_size = 8\n";

    #[test]
    fn effective_settings_follow_retained_bytes_through_edit_restore_and_cold_read() {
        let fixture = crate::tests::durable_test_tempdir();
        let storage = crate::tests::durable_test_tempdir();
        let paths = runtime_paths(storage.path());
        let cancellation = Cancellation::new();
        fs::create_dir(fixture.path().join("pkg")).unwrap();
        fs::write(fixture.path().join(".editorconfig"), ROOT).unwrap();
        fs::write(fixture.path().join("pkg/file.md"), b"content\n").unwrap();
        let config = fixture.path().join("pkg/.editorconfig");
        fs::write(&config, INITIAL).unwrap();
        let mut service =
            FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();

        let first = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        let original = selector(&service, first.generation, "pkg/file.md");
        check_settings(&service, &original, INITIAL, 4, &cancellation);
        assert_eq!(
            service
                .index_repository(fixture.path(), &cancellation)
                .unwrap()
                .generation,
            first.generation
        );
        fs::write(&config, EDITED).unwrap();
        check_settings(&service, &original, INITIAL, 4, &cancellation);
        let edit = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_ne!(edit.generation, first.generation);
        let edited = selector(&service, edit.generation, "pkg/file.md");
        check_settings(&service, &edited, EDITED, 8, &cancellation);
        check_settings(&service, &original, INITIAL, 4, &cancellation);

        fs::write(&config, INITIAL).unwrap();
        let restore = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_ne!(restore.generation, edit.generation);
        let restored = selector(&service, restore.generation, "pkg/file.md");
        check_settings(&service, &restored, INITIAL, 4, &cancellation);
        let partial = SourceRef::new(
            original.repository(),
            original.generation(),
            SourceSpan::new(original.span().file(), 0, 1).unwrap(),
            original.content_hash(),
            None,
        );
        assert!(matches!(
            service.source_editorconfig(&partial, FirstSliceBudget::default(), &cancellation),
            Err(FirstSliceError::GenerationMismatch)
        ));
        assert!(matches!(
            service.source_editorconfig(
                &original,
                FirstSliceBudget::default().reduce_max_source_verification_bytes(1),
                &cancellation
            ),
            Err(FirstSliceError::BudgetExceeded)
        ));

        drop(service);
        fs::write(config, b"changed without publication\n").unwrap();
        let (cold, _) = FirstSliceService::open_durable_deferred(4, paths.state_dir()).unwrap();
        assert!(
            cold.loaded_generation_snapshot(restored.generation())
                .is_err()
        );
        for (target, bytes, columns) in [
            (&original, INITIAL, 4),
            (&edited, EDITED, 8),
            (&restored, INITIAL, 4),
        ] {
            check_settings(&cold, target, bytes, columns, &cancellation);
            assert!(
                cold.loaded_generation_snapshot(target.generation())
                    .is_err()
            );
        }
    }

    #[test]
    fn retired_selector_reports_stale_generation_without_rebinding_the_source() {
        let fixture = crate::tests::durable_test_tempdir();
        let storage = crate::tests::durable_test_tempdir();
        let paths = runtime_paths(storage.path());
        let cancellation = Cancellation::new();
        fs::create_dir(fixture.path().join("pkg")).unwrap();
        fs::write(fixture.path().join(".editorconfig"), ROOT).unwrap();
        fs::write(fixture.path().join("pkg/file.md"), b"content\n").unwrap();
        let config = fixture.path().join("pkg/.editorconfig");
        fs::write(&config, INITIAL).unwrap();
        let mut service =
            FirstSliceService::new_durable(2, paths.state_dir(), &cancellation).unwrap();
        let initial = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        let retired = selector(&service, initial.generation, "pkg/file.md");
        fs::write(&config, EDITED).unwrap();
        let edit = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        let retained = selector(&service, edit.generation, "pkg/file.md");
        check_settings(&service, &retired, INITIAL, 4, &cancellation);

        fs::write(config, INITIAL).unwrap();
        let head = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap();
        assert_ne!(head.generation, initial.generation);
        let active = selector(&service, head.generation, "pkg/file.md");
        let wrong_repository = SourceRef::new(
            RepositoryId::from_bytes([0xed; 16]),
            retained.generation(),
            retained.span(),
            retained.content_hash(),
            None,
        );
        let wrong_hash = SourceRef::new(
            retained.repository(),
            retained.generation(),
            retained.span(),
            content_hash(b"foreign bytes"),
            None,
        );
        let check = |service: &FirstSliceService| {
            for wrong in [&wrong_repository, &wrong_hash] {
                assert!(matches!(
                    service.source_editorconfig(wrong, FirstSliceBudget::default(), &cancellation),
                    Err(FirstSliceError::GenerationMismatch)
                ));
            }
            assert!(matches!(
                service.source_editorconfig(&retired, FirstSliceBudget::default(), &cancellation),
                Err(FirstSliceError::GenerationNotFound)
            ));
            check_settings(service, &retained, EDITED, 8, &cancellation);
            check_settings(service, &active, INITIAL, 4, &cancellation);
        };
        check(&service);
        drop(service);
        let (cold, _) = FirstSliceService::open_durable_deferred(2, paths.state_dir()).unwrap();
        check(&cold);
    }

    #[test]
    fn hidden_input_blocks_only_targets_that_need_it() {
        let fixture = crate::tests::durable_test_tempdir();
        let storage = crate::tests::durable_test_tempdir();
        let paths = runtime_paths(storage.path());
        let cancellation = Cancellation::new();
        fs::create_dir_all(fixture.path().join("pkg/safe")).unwrap();
        fs::write(fixture.path().join(".gitignore"), b"/pkg/.editorconfig\n").unwrap();
        fs::write(fixture.path().join(".editorconfig"), ROOT).unwrap();
        fs::write(fixture.path().join("pkg/.editorconfig"), EDITED).unwrap();
        fs::write(fixture.path().join("pkg/no.md"), b"content\n").unwrap();
        const CUTOFF: &[u8] = b"root = true\n[*]\nindent_size = 4\n";
        fs::write(fixture.path().join("pkg/safe/.editorconfig"), CUTOFF).unwrap();
        fs::write(fixture.path().join("pkg/safe/yes.md"), b"content\n").unwrap();
        let mut service =
            FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        let generation = service
            .index_repository(fixture.path(), &cancellation)
            .unwrap()
            .generation;
        let blocked = selector(&service, generation, "pkg/no.md");
        let clear = selector(&service, generation, "pkg/safe/yes.md");
        let result = service
            .source_editorconfig(&blocked, FirstSliceBudget::default(), &cancellation)
            .unwrap();
        assert!(
            matches!(result.outcome, SourceEditorConfigOutcome::Unknown { reason: SourceEditorConfigUnknown::Evaluation(EditorConfigUnknown::Unavailable { ref directory, reason: EditorConfigUnavailable::Excluded }) } if directory == "pkg")
        );
        let result = service
            .source_editorconfig(&clear, FirstSliceBudget::default(), &cancellation)
            .unwrap();
        let SourceEditorConfigOutcome::Effective { settings } = result.outcome else {
            panic!("a nearer root cutoff must be effective");
        };
        assert_eq!(
            settings.root.unwrap().value.content_hash(),
            content_hash(CUTOFF)
        );
        assert_eq!(
            settings.properties["indent_size"].value,
            EditorConfigValue::Columns(NonZeroU32::new(4).unwrap())
        );

        let mut process_local = FirstSliceService::new(2).unwrap();
        let legacy = process_local
            .index_repository(fixture.path(), &cancellation)
            .unwrap()
            .generation;
        let target = selector(&process_local, legacy, "pkg/no.md");
        let result = process_local
            .source_editorconfig(&target, FirstSliceBudget::default(), &cancellation)
            .unwrap();
        assert!(matches!(
            result.outcome,
            SourceEditorConfigOutcome::Unknown {
                reason: SourceEditorConfigUnknown::UnobservedAncestry
            }
        ));
    }

    fn runtime_paths(root: &std::path::Path) -> RuntimePaths {
        let paths = RuntimePaths::new(root.join("state"), root.join("runtime")).unwrap();
        paths.prepare_owner().unwrap();
        paths
    }

    fn selector(service: &FirstSliceService, generation: GenerationId, path: &str) -> SourceRef {
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let record = snapshot
            .document()
            .files
            .iter()
            .find(|record| record.path == path)
            .unwrap();
        whole_file_reference(record).unwrap()
    }

    fn check_settings(
        service: &FirstSliceService,
        target: &SourceRef,
        content: &[u8],
        width: u32,
        cancellation: &Cancellation,
    ) {
        let result = service
            .source_editorconfig(target, FirstSliceBudget::default(), cancellation)
            .unwrap();
        assert_eq!(result.source, *target);
        assert_eq!(result.path, "pkg/file.md");
        let SourceEditorConfigOutcome::Effective { settings } = result.outcome else {
            panic!("expected settings from both retained configurations");
        };
        let root = settings.root.unwrap();
        assert_eq!(root.value.content_hash(), content_hash(ROOT));
        assert_eq!(
            (root.value.span().start_byte(), root.value.span().end_byte()),
            (7, 11)
        );
        let direct = &settings.properties["indent_size"];
        let derived = &settings.properties["tab_width"];
        assert_eq!(
            direct.value,
            EditorConfigValue::Columns(NonZeroU32::new(width).unwrap())
        );
        assert_eq!(derived.value, direct.value);
        assert_eq!(derived.evidence, direct.evidence);
        assert_eq!(
            derived.derivation,
            Some(EditorConfigDerivation::TabWidthFromIndentSize)
        );
        let value = &direct.evidence.value;
        assert_ne!(value.span().file(), target.span().file());
        assert_eq!(value.generation(), target.generation());
        assert_eq!(value.content_hash(), content_hash(content));
        assert_eq!(
            (value.span().start_byte(), value.span().end_byte()),
            (18, 19)
        );
    }
}
