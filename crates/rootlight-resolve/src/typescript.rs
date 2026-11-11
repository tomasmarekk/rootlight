//! Source-owned relative TypeScript imports over the retained module inventory.
//! Exact edges identify native file modules, without package exports, alias
//! configuration, imported-name resolution, or compiler extension precedence.

use std::collections::BTreeMap;

use rootlight_cancel::Cancellation;
use rootlight_ids::{FactId, FileId, SymbolId};
use rootlight_ir::{
    ContainerRef, EntityKind, EntityRecord, ExtensionEnvelope, FileRecord, OccurrenceRecord,
    OccurrenceRole, ProducerKind, ProvenanceRecord, SourceSpan,
};

use crate::{
    CandidateExplanation, CompletenessAssumption, RESOLVER_PROVIDER_NAME,
    RESOLVER_PROVIDER_VERSION, ResolutionDecision, ResolutionError, ResolutionExplanation,
    ResolutionOutcome, ResolutionRule, ResolutionSignal, UnresolvedReason,
};

pub(crate) const RULE: &str = "typescript-relative-module-import-v1.indexed_snapshot";
pub(crate) const BUILD_GAP: &str = "typescript-module-import-build-context-unverified";

pub(crate) struct Proof<'a> {
    pub(crate) envelope: &'a ExtensionEnvelope,
    pub(crate) target: &'a EntityRecord,
    pub(crate) target_file: &'a FileRecord,
}

#[derive(Default)]
pub(crate) struct TypeScriptIndex<'a> {
    imports: BTreeMap<SourceSpan, Option<&'a ExtensionEnvelope>>,
    targets: BTreeMap<SourceSpan, Option<(&'a EntityRecord, &'a FileRecord)>>,
    preparation_work: usize,
    context: Option<rootlight_ids::ContentHash>,
}

impl<'a> TypeScriptIndex<'a> {
    pub(crate) fn build(
        files: &BTreeMap<FileId, &'a FileRecord>,
        entities: &BTreeMap<SymbolId, &'a EntityRecord>,
        provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
        extensions: &'a [ExtensionEnvelope],
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let mut index = Self::default();
        if !files.values().any(|file| file.language == "typescript")
            || !extensions.iter().any(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
            })
        {
            return Ok(index);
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
        for entity in entities
            .values()
            .copied()
            .filter(|entity| entity.language == "typescript" && entity.kind == EntityKind::Module)
        {
            cancellation.check()?;
            index.charge(1)?;
            inventory.extend_from_slice(entity.id.as_bytes());
            let Some(ContainerRef::File(file)) = entity.container else {
                continue;
            };
            let valid = files.get(&file).is_some_and(|file| {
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
                        record.producer_kind == ProducerKind::Parser
                            && record.language == "typescript"
                    })
            });
            modules
                .entry(file)
                .and_modify(|entry| *entry = None)
                .or_insert(valid.then_some(entity));
        }
        for envelope in extensions.iter().filter(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE
        }) {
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
            if file.language != "typescript"
                || source.repository() != file.repository
                || source.generation() != file.generation
                || source.content_hash() != file.content_hash
                || source.span().end_byte() > file.byte_length
                || envelope.provenance != file.provenance
                || !provenance.get(&file.provenance).is_some_and(|record| {
                    record.producer_kind == ProducerKind::Parser && record.language == "typescript"
                })
            {
                continue;
            }
            let span = source.span();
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
        Ok(index)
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
        let envelope = self
            .imports
            .get(&occurrence.source.span())
            .copied()
            .flatten()?;
        (envelope.evidence.source.as_ref() == Some(&occurrence.source)).then_some(envelope)
    }

    pub(crate) fn proof(&self, occurrence: &OccurrenceRecord) -> Option<Proof<'a>> {
        let envelope = self.native_envelope(occurrence)?;
        let (target, target_file) = self
            .targets
            .get(&occurrence.source.span())
            .copied()
            .flatten()?;
        Some(Proof {
            envelope,
            target,
            target_file,
        })
    }

    pub(crate) fn resolve(&self, occurrence: &OccurrenceRecord) -> ResolutionDecision {
        let confidence =
            rootlight_ir::Confidence::new(900).expect("native module confidence is valid");
        let proof = self.proof(occurrence);
        let (outcome, candidates) = match proof {
            Some(proof) => (
                ResolutionOutcome::Resolved {
                    symbol: proof.target.id,
                    confidence,
                },
                vec![CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![ResolutionSignal::NativeRelativeModule],
                    penalties: Vec::new(),
                }],
            ),
            None => (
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
                rule: ResolutionRule::TypeScriptRelativeModule,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates,
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![
                    CompletenessAssumption::ValidatedNormalizedDocument,
                    CompletenessAssumption::SingleGeneration,
                    CompletenessAssumption::IndexedRelativeModuleSnapshot,
                    CompletenessAssumption::NoRepositoryExecution,
                ],
            },
        }
    }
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

fn relative_candidates(importer: &str, module: &str) -> Option<Vec<String>> {
    if !(module.starts_with("./") || module.starts_with("../"))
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
    let directory = module.ends_with('/') || module.ends_with("/.") || module.ends_with("/..");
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
