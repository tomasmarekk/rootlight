//! Links authenticated TypeScript wildcard module strings in the complete source frame.

use rootlight_adapters::{ProjectModuleResolution, SemanticProjectLanguage};
use rootlight_ir::{Confidence, ContainerRef, EvidenceKind, FactRef, OccurrenceTarget};

use super::*;

const PRODUCER: &str = "rootlight-typescript-star-exports";
const RULE: &str = "typescript.written-star-export-source/1";
pub(super) const REVISION: &[u8] = RULE.as_bytes();

pub(super) struct Module<'a> {
    pub(super) file: &'a FileRecord,
    pub(super) symbol: SymbolId,
    pub(super) source: &'a SourceRef,
    pub(super) snapshot: &'a SourceSnapshot,
}

pub(super) fn owned_modules<'a>(
    document: &'a NormalizedIrDocument,
    sources: &'a [RustSourceInput],
    cancellation: &Cancellation,
) -> Result<BTreeMap<FileId, Module<'a>>, FirstSliceError> {
    let files = document
        .files
        .iter()
        .filter(|file| {
            !file.generated
                && matches!(
                    file.language.as_str(),
                    "typescript" | "javascript" | "tsx" | "jsx"
                )
        })
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let snapshots = sources
        .iter()
        .map(|input| (input.snapshot.file(), &input.snapshot))
        .collect::<BTreeMap<_, _>>();
    let mut selected = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        let Some(ContainerRef::File(id)) = entity.container else {
            continue;
        };
        let (Some(file), Some(source)) = (files.get(&id), entity.evidence.source.as_ref()) else {
            continue;
        };
        if entity.kind == EntityKind::Module
            && entity.canonical_name == file.path
            && let Some((snapshot, whole)) =
                gyp_source_files::authenticated(document, file, &snapshots)?
            && whole == *source
        {
            selected
                .entry(id)
                .and_modify(|value| *value = None)
                .or_insert(Some(Module {
                    file,
                    symbol: entity.id,
                    source,
                    snapshot,
                }));
        }
    }
    Ok(selected
        .into_iter()
        .filter_map(|(id, value)| value.map(|module| (id, module)))
        .collect())
}

fn append_source(
    output: &mut NormalizedIrDocument,
    host: &Module<'_>,
    target: &Module<'_>,
    span: SourceSpan,
    settings: &[SourceRef],
) -> Result<(), FirstSliceError> {
    let source = SourceRef::new(
        output.repository,
        output.generation,
        span,
        host.source.content_hash(),
        None,
    );
    let lo = usize::try_from(span.start_byte()).map_err(|_| FirstSliceError::Limits)?;
    let hi = usize::try_from(span.end_byte()).map_err(|_| FirstSliceError::Limits)?;
    let text = host
        .snapshot
        .content()
        .get(lo..hi)
        .ok_or(FirstSliceError::Identity)?;
    let parents = BTreeSet::from([
        FactRef::File(host.file.id),
        FactRef::File(target.file.id),
        FactRef::Entity(host.symbol),
        FactRef::Entity(target.symbol),
    ]);
    let evidence = FactEvidence {
        source: Some(source.clone()),
        derivation: parents.iter().copied().collect(),
    };
    let context = first_slice_build_context();
    let mut provenance = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: output.repository,
        generation: output.generation,
        producer_kind: ProducerKind::Rule,
        producer: ProducerIdentity::new(PRODUCER, "1", context)
            .map_err(|_| FirstSliceError::Identity)?,
        binary_digest: content_hash(RULE.as_bytes()),
        frontend_version: None,
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierD,
        build_context: BuildContextIdentity::new(context),
        input_sources: settings
            .iter()
            .chain([host.source, target.source])
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        evidence_sources: vec![source.clone()],
        derivation_parents: parents.into_iter().collect(),
        rule: Some(RULE.to_owned()),
    };
    provenance.id =
        derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
    let mut occurrence = OccurrenceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: output.repository,
        generation: output.generation,
        file: host.file.id,
        source: source.clone(),
        role: OccurrenceRole::Reference,
        enclosing: Some(host.symbol),
        target: OccurrenceTarget::Resolved {
            symbol: target.symbol,
        },
        syntactic_text_hash: content_hash(text),
        syntax_kind: "typescript.star_export_source.reference".to_owned(),
        provenance: provenance.id,
        evidence: evidence.clone(),
        confidence: Confidence::new(1000).map_err(|_| FirstSliceError::Identity)?,
    };
    occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence)
        .map_err(|_| FirstSliceError::Identity)?;
    for (subject, predicate) in [
        (
            RelationEndpoint::Occurrence(occurrence.id),
            RelationPredicate::RefersTo,
        ),
        (
            RelationEndpoint::Entity(host.symbol),
            RelationPredicate::DependsOn,
        ),
    ] {
        let mut relation = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: output.repository,
            generation: output.generation,
            subject,
            predicate,
            object: RelationEndpoint::Entity(target.symbol),
            confidence: occurrence.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: provenance.id,
            evidence: evidence.clone(),
        };
        relation.id =
            derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
        output.relations.push(relation);
    }
    output.provenance.push(provenance);
    output.occurrences.push(occurrence);
    Ok(())
}

fn plan(
    document: &NormalizedIrDocument,
    routes: &TypeScriptProjectRoutes<'_>,
    sources: &[RustSourceInput],
    manifest: &[u8],
    settings: &[SourceRef],
    cancellation: &Cancellation,
) -> Result<(NormalizedIrDocument, BTreeSet<SourceRef>), FirstSliceError> {
    let mut projected = NormalizedIrDocument::empty(document.repository, document.generation);
    projected.version = document.version;
    let modules = owned_modules(document, sources, cancellation)?;
    let paths = document
        .files
        .iter()
        .map(|file| (file.id, file.path.as_str()));
    let resolution =
        ProjectModuleResolution::from_manifest(manifest, SemanticProjectLanguage::TypeScript);
    let mut remaining = MAX_RESOLUTION_WORK_LIMIT;
    let mut bound = BTreeSet::new();
    for (file, (hash, inventory)) in routes {
        check_cancellation(cancellation)?;
        let Some(host) = modules
            .get(file)
            .filter(|host| host.source.content_hash() == *hash)
        else {
            continue;
        };
        for route in inventory.authored_exports() {
            let Some(statement) = route.wildcard_export else {
                continue;
            };
            check_cancellation(cancellation)?;
            let targets = match resolution.typescript_native_targets(
                host.file.path.as_str(),
                route.module,
                paths.clone(),
                || {
                    check_cancellation(cancellation)?;
                    remaining = remaining
                        .checked_sub(document.files.len())
                        .ok_or(FirstSliceError::Limits)?;
                    Ok(())
                },
            ) {
                Ok(targets) => targets,
                Err(FirstSliceError::Limits) => return Ok((projected, bound)),
                Err(error) => return Err(error),
            };
            if let [target] = targets.as_slice()
                && let Some(target) = modules.get(target)
            {
                append_source(&mut projected, host, target, route.module_span, settings)?;
                bound.insert(SourceRef::new(
                    document.repository,
                    document.generation,
                    statement,
                    *hash,
                    None,
                ));
            }
        }
    }
    Ok((projected, bound))
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    routes: &TypeScriptProjectRoutes<'_>,
    sources: &[RustSourceInput],
    configuration: ContentHash,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admit_workspace: &mut impl FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let mut old = BTreeSet::new();
    let mut project_provenance = BTreeSet::new();
    for row in &document.provenance {
        check_cancellation(cancellation)?;
        if row.producer.name() == PRODUCER && row.rule.as_deref() == Some(RULE) {
            old.insert(row.id);
        }
        if row.language == "typescript"
            && row.rule.as_deref() == Some("rootlight.project-structural.v1")
        {
            project_provenance.insert(row.id);
        }
    }
    let count = routes
        .values()
        .flat_map(|(_, inventory)| inventory.authored_exports())
        .filter(|route| route.wildcard_export.is_some())
        .count();
    if count == 0 && old.is_empty() {
        return Ok(());
    }
    let settings = document
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.path.rsplit('/').next(),
                Some("tsconfig.json" | "jsconfig.json")
            )
        })
        .filter_map(|file| file.evidence.source.clone())
        .collect::<Vec<_>>();
    let per_site = settings
        .len()
        .checked_mul(256)
        .and_then(|bytes| bytes.checked_add(8192))
        .ok_or(FirstSliceError::Limits)?;
    let scratch = count
        .checked_add(old.len())
        .and_then(|count| count.checked_mul(per_site))
        .and_then(|bytes| bytes.checked_add(document.files.len().checked_mul(512)?))
        .ok_or(FirstSliceError::Limits)?;
    let workspace = generation_neutral_workspace_bytes(document, || cancellation.check().is_ok())
        .map_err(|_| current_cancellation(cancellation).unwrap_or(FirstSliceError::Limits))?
        .checked_add(u64::try_from(scratch).map_err(|_| FirstSliceError::Limits)?)
        .ok_or(FirstSliceError::Limits)?;
    admit_workspace(workspace)?;
    let manifest = project_context_manifest("typescript", configuration, sources)?;
    let (mut next, bound) = plan(
        document,
        routes,
        sources,
        &manifest,
        &settings,
        cancellation,
    )?;
    let mut before = NormalizedIrDocument::empty(document.repository, document.generation);
    before.version = document.version;
    before.provenance.extend(
        document
            .provenance
            .iter()
            .filter(|row| old.contains(&row.id))
            .cloned(),
    );
    before.occurrences.extend(
        document
            .occurrences
            .iter()
            .filter(|row| old.contains(&row.provenance))
            .cloned(),
    );
    before.relations.extend(
        document
            .relations
            .iter()
            .filter(|row| old.contains(&row.provenance))
            .cloned(),
    );
    let obsolete_gap = |row: &SkippedRegion| {
        row.domain == IrFactDomain::Relations
            && row.reason == SkippedRegionReason::UnsupportedConstruct
            && row.detail == "ecmascript-reexport-evidence-unavailable"
            && row.evidence.source.as_ref() == Some(&row.source)
            && row.evidence.derivation.is_empty()
            && project_provenance.contains(&row.provenance)
            && bound.contains(&row.source)
    };
    before.skipped_regions.extend(
        document
            .skipped_regions
            .iter()
            .filter(|row| obsolete_gap(row))
            .cloned(),
    );
    let next_usage = measure_append_usage(&next, limits, cancellation)?;
    measure_append_usage(document, limits, cancellation)?
        .checked_sub(measure_append_usage(&before, limits, cancellation)?)
        .and_then(|usage| usage.checked_add(next_usage, limits))
        .map_err(|error| map_ir_usage_error(error, cancellation))?;
    document
        .provenance
        .try_reserve(next.provenance.len())
        .map_err(|_| FirstSliceError::Limits)?;
    document
        .occurrences
        .try_reserve(next.occurrences.len())
        .map_err(|_| FirstSliceError::Limits)?;
    document
        .relations
        .try_reserve(next.relations.len())
        .map_err(|_| FirstSliceError::Limits)?;
    check_cancellation(cancellation)?;
    document.provenance.retain(|row| !old.contains(&row.id));
    document
        .occurrences
        .retain(|row| !old.contains(&row.provenance));
    document
        .relations
        .retain(|row| !old.contains(&row.provenance));
    document.skipped_regions.retain(|row| !obsolete_gap(row));
    document.provenance.append(&mut next.provenance);
    document.occurrences.append(&mut next.occurrences);
    document.relations.append(&mut next.relations);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_module_evidence_tracks_the_configured_source_after_edit_and_restore() {
        const ENTRY: &str = "export * from '@surface/api';\nexport * from './not-present';\n";
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(root.join("entry.ts"), ENTRY).unwrap();
        for directory in ["primary", "alternate"] {
            std::fs::create_dir(root.join(directory)).unwrap();
            std::fs::write(
                root.join(directory).join("api.ts"),
                "export const value = 1;\n",
            )
            .unwrap();
        }
        let cancellation = Cancellation::new();
        let mut service = FirstSliceService::new(3).unwrap();
        for (directory, expected) in [
            ("primary", Some("primary/api.ts")),
            ("alternate", Some("alternate/api.ts")),
            ("unavailable", None),
            ("primary", Some("primary/api.ts")),
        ] {
            std::fs::write(root.join("tsconfig.json"), format!(r#"{{"compilerOptions":{{"baseUrl":".","paths":{{"@surface/*":["{directory}/*"]}}}}}}"#)).unwrap();
            let published = service
                .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
                .unwrap();
            let snapshot = service
                .loaded_generation_snapshot(published.generation)
                .unwrap();
            let graph = snapshot.document();
            let sites = graph
                .occurrences
                .iter()
                .filter(|row| row.syntax_kind == "typescript.star_export_source.reference")
                .collect::<Vec<_>>();
            let Some(expected) = expected else {
                assert!(sites.is_empty());
                continue;
            };
            let [site] = sites.as_slice() else {
                panic!("expected one authenticated local wildcard source");
            };
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("the local module source resolves");
            };
            let target = graph.entities.iter().find(|row| row.id == symbol).unwrap();
            assert_eq!(target.kind, EntityKind::Module);
            assert_eq!(target.canonical_name, expected);
            let span = site.source.span();
            assert_eq!(
                &ENTRY[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                "'@surface/api'"
            );
            for (subject, predicate) in [
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                ),
                (
                    RelationEndpoint::Entity(site.enclosing.unwrap()),
                    RelationPredicate::DependsOn,
                ),
            ] {
                let relations = graph
                    .relations
                    .iter()
                    .filter(|row| {
                        row.subject == subject
                            && row.predicate == predicate
                            && row.evidence.source.as_ref() == Some(&site.source)
                    })
                    .collect::<Vec<_>>();
                let [relation] = relations.as_slice() else {
                    panic!("expected the exact wildcard module edge");
                };
                assert_eq!(relation.object, RelationEndpoint::Entity(symbol));
            }
        }
    }
}
