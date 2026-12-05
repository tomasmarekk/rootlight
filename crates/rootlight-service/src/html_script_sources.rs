//! Authenticates written HTML script sources against captured repository files.

use super::*;

use rootlight_ir::{Confidence, ContainerRef, EvidenceKind, FactRef, OccurrenceTarget};

mod classic_bindings;

const SOURCE_VALUE: &str = "html.text.string";
const SCRIPT_REFERENCE: &str = "html.script_source.reference";
const RULE: &str = "html.relative-script-source/1";
const PRODUCER: &str = "rootlight-html-script-sources";
const UNAVAILABLE: &str = "html-relative-script-source-unavailable";
pub(super) const REVISION: &[u8] = b"rootlight.html-script-evidence/2";

struct Script<'a> {
    element: &'a EntityRecord,
    source: Option<&'a EntityRecord>,
    kind: Option<&'a EntityRecord>,
    ambiguous: bool,
    unordered: bool,
}

fn element_owner(entity: &EntityRecord) -> Option<SymbolId> {
    match entity.container {
        Some(ContainerRef::Entity(parent)) => Some(parent),
        _ => None,
    }
}

fn mark_attribute<'a>(script: &mut Script<'a>, attribute: &'a EntityRecord) {
    script.unordered |= [
        "async",
        "defer",
        "nomodule",
        "language",
        "integrity",
        "for",
        "event",
    ]
    .iter()
    .any(|name| attribute.canonical_name.eq_ignore_ascii_case(name));
    let previous = if attribute.canonical_name.eq_ignore_ascii_case("src") {
        script.source.replace(attribute)
    } else if attribute.canonical_name.eq_ignore_ascii_case("type") {
        script.kind.replace(attribute)
    } else {
        return;
    };
    script.ambiguous |= previous.is_some();
}

fn active_markup(
    script: &EntityRecord,
    elements: &BTreeMap<SymbolId, &EntityRecord>,
    cancellation: &Cancellation,
) -> Result<bool, FirstSliceError> {
    let mut parent = element_owner(script);
    for _ in 0..elements.len() {
        check_cancellation(cancellation)?;
        let Some(ancestor) = parent.and_then(|parent| elements.get(&parent)) else {
            return Ok(true);
        };
        if ["template", "noscript", "script", "svg", "math"]
            .iter()
            .any(|name| ancestor.canonical_name.eq_ignore_ascii_case(name))
        {
            return Ok(false);
        }
        parent = element_owner(ancestor);
    }
    Err(FirstSliceError::Identity)
}

fn contained_source(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}

fn physical_text<'a>(source: &SourceRef, snapshot: &'a SourceSnapshot) -> Option<&'a [u8]> {
    if source.span().file() != snapshot.file() || source.content_hash() != snapshot.content_hash() {
        return None;
    }
    let span = source.span();
    let start = usize::try_from(span.start_byte()).ok()?;
    let end = usize::try_from(span.end_byte()).ok()?;
    snapshot.content().get(start..end)
}

fn plain_source_value<'a>(
    occurrence: &OccurrenceRecord,
    snapshot: &'a SourceSnapshot,
) -> Option<&'a str> {
    if occurrence.role != OccurrenceRole::StringEvidence
        || occurrence.syntax_kind != SOURCE_VALUE
        || !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
        || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
    {
        return None;
    }
    let bytes = physical_text(&occurrence.source, snapshot)?;
    (content_hash(bytes) == occurrence.syntactic_text_hash)
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

fn plain_relative_url(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with('/')
        && !raw.contains([':', '\\', '?', '#', '%', '&'])
        && !raw.chars().any(char::is_whitespace)
}

struct ScriptMention<'a> {
    carrier: &'a EntityRecord,
    attribute: &'a EntityRecord,
    value: &'a OccurrenceRecord,
    host: &'a FileRecord,
    snapshot: &'a SourceSnapshot,
    ordered_classic: bool,
}

struct ScriptMarkup<'a> {
    mentions: Vec<ScriptMention<'a>>,
    active: BTreeMap<FileId, Vec<&'a EntityRecord>>,
}

fn mentions<'a>(
    document: &'a NormalizedIrDocument,
    snapshots: &BTreeMap<FileId, &'a SourceSnapshot>,
    cancellation: &Cancellation,
) -> Result<ScriptMarkup<'a>, FirstSliceError> {
    let html = document
        .files
        .iter()
        .filter(|file| file.language == "html")
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let mut result = ScriptMarkup {
        mentions: Vec::new(),
        active: BTreeMap::new(),
    };
    if html.is_empty() {
        return Ok(result);
    }
    let mut elements = BTreeMap::new();
    let mut scripts = BTreeMap::new();
    let mut rebase = BTreeSet::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.kind != EntityKind::MarkupElement || entity.language != "html" {
            continue;
        }
        let Some(source) = entity.evidence.source.as_ref() else {
            continue;
        };
        let file = source.span().file();
        if !html.contains_key(&file) {
            continue;
        }
        elements.insert(entity.id, entity);
        if entity.canonical_name.eq_ignore_ascii_case("base") {
            rebase.insert(file);
        }
        if entity.canonical_name.eq_ignore_ascii_case("script") {
            scripts.insert(
                entity.id,
                Script {
                    element: entity,
                    source: None,
                    kind: None,
                    ambiguous: false,
                    unordered: false,
                },
            );
        }
    }
    for attribute in &document.entities {
        check_cancellation(cancellation)?;
        if attribute.kind == EntityKind::MarkupAttribute
            && attribute.language == "html"
            && let Some(script) = element_owner(attribute).and_then(|id| scripts.get_mut(&id))
        {
            mark_attribute(script, attribute);
        }
    }
    let mut values = scripts
        .values()
        .filter(|script| !script.ambiguous && script.source.is_some())
        .flat_map(|script| [script.source, script.kind].into_iter().flatten())
        .map(|attribute| (attribute.id, (None, false)))
        .collect::<BTreeMap<_, _>>();
    for occurrence in &document.occurrences {
        check_cancellation(cancellation)?;
        if occurrence.syntax_kind == SOURCE_VALUE
            && let Some((stored, ambiguous)) =
                occurrence.enclosing.and_then(|id| values.get_mut(&id))
        {
            *ambiguous |= stored.replace(occurrence).is_some();
        }
    }
    for (&file, &snapshot) in snapshots {
        check_cancellation(cancellation)?;
        if !html.contains_key(&file) {
            continue;
        }
        let bytes = snapshot.content();
        for start in (0..bytes.len()).step_by(64 * 1024) {
            check_cancellation(cancellation)?;
            let end = start.saturating_add(64 * 1024 + 4).min(bytes.len());
            if bytes[start..end]
                .windows(5)
                .any(|prefix| prefix.eq_ignore_ascii_case(b"<base"))
            {
                rebase.insert(file);
                break;
            }
        }
    }
    for script in scripts.values() {
        check_cancellation(cancellation)?;
        let Some(carrier) = script.element.evidence.source.as_ref() else {
            continue;
        };
        let file = carrier.span().file();
        let Some(host) = html.get(&file).copied() else {
            continue;
        };
        let Some(snapshot) = snapshots.get(&file).copied() else {
            continue;
        };
        if rebase.contains(&file) || !active_markup(script.element, &elements, cancellation)? {
            continue;
        }
        let active = result.active.entry(file).or_default();
        active.try_reserve(1).map_err(|_| FirstSliceError::Limits)?;
        active.push(script.element);
        let Some(attribute) = script.source.filter(|_| !script.ambiguous) else {
            continue;
        };
        let Some((Some(value), false)) = values.get(&attribute.id) else {
            continue;
        };
        if !owns_value(script.element, attribute, value) {
            continue;
        }
        let mut classic = true;
        if let Some(kind) = script.kind {
            let Some((Some(value), false)) = values.get(&kind.id) else {
                continue;
            };
            let Some(kind_value) =
                plain_source_value(value, snapshot).filter(|value| classic_or_module(value))
            else {
                continue;
            };
            if !owns_value(script.element, kind, value) {
                continue;
            }
            classic = !kind_value.trim_ascii().eq_ignore_ascii_case("module");
        }
        result
            .mentions
            .try_reserve(1)
            .map_err(|_| FirstSliceError::Limits)?;
        result.mentions.push(ScriptMention {
            carrier: script.element,
            attribute,
            value,
            host,
            snapshot,
            ordered_classic: classic && !script.unordered,
        });
    }
    Ok(result)
}

fn classic_or_module(value: &str) -> bool {
    let value = value.trim_ascii();
    ["", "module", "text/javascript", "application/javascript"]
        .iter()
        .any(|kind| value.eq_ignore_ascii_case(kind))
}

fn owns_value(carrier: &EntityRecord, attribute: &EntityRecord, value: &OccurrenceRecord) -> bool {
    let (Some(element), Some(attribute_source)) = (
        carrier.evidence.source.as_ref(),
        attribute.evidence.source.as_ref(),
    ) else {
        return false;
    };
    value.enclosing == Some(attribute.id)
        && value.provenance == attribute.provenance
        && attribute.provenance == carrier.provenance
        && contained_source(element, attribute_source)
        && contained_source(attribute_source, &value.source)
}

struct ScriptTarget {
    file: FileId,
    module: SymbolId,
    source: SourceRef,
}

struct LoadingSite {
    script: SourceRef,
    host: SourceRef,
    path: SourceRef,
    path_fact: FactId,
    element: SymbolId,
    ordered_classic: bool,
}

type LoadingSites = Vec<Vec<Option<LoadingSite>>>;

fn classic_prefix(page: &[Option<LoadingSite>]) -> impl Iterator<Item = &LoadingSite> {
    page.iter()
        .map_while(Option::as_ref)
        .take_while(|site| site.ordered_classic)
}

fn target(
    document: &NormalizedIrDocument,
    relative: &RelativePath,
    files: &BTreeMap<FileId, &FileRecord>,
    snapshots: &BTreeMap<FileId, &SourceSnapshot>,
    modules: &BTreeMap<FileId, Option<SymbolId>>,
) -> Result<Option<ScriptTarget>, FirstSliceError> {
    let id = rootlight_ids::derive_file(rootlight_ids::FileIdentity {
        repository: document.repository,
        path_identity: relative.identity_bytes(),
    })
    .id();
    let (Some(file), Some(Some(module))) = (files.get(&id), modules.get(&id)) else {
        return Ok(None);
    };
    let Some((_, source)) = gyp_source_files::authenticated(document, file, snapshots)? else {
        return Ok(None);
    };
    Ok(Some(ScriptTarget {
        file: id,
        module: *module,
        source,
    }))
}

fn append_link(
    output: &mut NormalizedIrDocument,
    site: &ScriptMention<'_>,
    origin: SourceRef,
    target: Option<ScriptTarget>,
) -> Result<(), FirstSliceError> {
    let source = &site.value.source;
    let mut inputs = vec![origin];
    let mut parents = vec![
        FactRef::Fact(site.value.id),
        FactRef::Entity(site.attribute.id),
        FactRef::Entity(site.carrier.id),
        FactRef::File(site.host.id),
    ];
    if let Some(target) = &target {
        inputs.push(target.source.clone());
        parents.extend([FactRef::File(target.file), FactRef::Entity(target.module)]);
    }
    inputs.sort_unstable();
    inputs.dedup();
    parents.sort_unstable();
    parents.dedup();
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
        language: "html".to_owned(),
        tier: AnalysisTier::TierD,
        build_context: BuildContextIdentity::new(context),
        input_sources: inputs,
        evidence_sources: vec![source.clone()],
        derivation_parents: parents.clone(),
        rule: Some(RULE.to_owned()),
    };
    provenance.id =
        derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
    let evidence = FactEvidence {
        source: Some(source.clone()),
        derivation: parents,
    };
    let provenance_id = provenance.id;
    output.provenance.push(provenance);
    let Some(target) = target else {
        let mut gap = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: output.repository,
            generation: output.generation,
            source: source.clone(),
            domain: IrFactDomain::Relations,
            reason: SkippedRegionReason::UnsupportedConstruct,
            detail: UNAVAILABLE.to_owned(),
            provenance: provenance_id,
            evidence,
        };
        gap.id = derive_skipped_region_id(&gap).map_err(|_| FirstSliceError::Identity)?;
        output.skipped_regions.push(gap);
        return Ok(());
    };
    let confidence = Confidence::new(1000).map_err(|_| FirstSliceError::Identity)?;
    let mut occurrence = OccurrenceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: output.repository,
        generation: output.generation,
        file: site.host.id,
        source: source.clone(),
        role: OccurrenceRole::Reference,
        enclosing: Some(site.attribute.id),
        target: OccurrenceTarget::Resolved {
            symbol: target.module,
        },
        syntactic_text_hash: site.value.syntactic_text_hash,
        syntax_kind: SCRIPT_REFERENCE.to_owned(),
        provenance: provenance_id,
        evidence: evidence.clone(),
        confidence,
    };
    occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence)
        .map_err(|_| FirstSliceError::Identity)?;
    for (subject, predicate, object) in [
        (
            RelationEndpoint::Occurrence(occurrence.id),
            RelationPredicate::RefersTo,
            RelationEndpoint::Entity(target.module),
        ),
        (
            RelationEndpoint::File(site.host.id),
            RelationPredicate::DependsOn,
            RelationEndpoint::File(target.file),
        ),
    ] {
        let mut relation = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: output.repository,
            generation: output.generation,
            subject,
            predicate,
            object,
            confidence,
            evidence_kind: EvidenceKind::Syntax,
            provenance: provenance_id,
            evidence: evidence.clone(),
        };
        relation.id =
            derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
        output.relations.push(relation);
    }
    output.occurrences.push(occurrence);
    Ok(())
}

fn modules(
    document: &NormalizedIrDocument,
    files: &BTreeMap<FileId, &FileRecord>,
    cancellation: &Cancellation,
) -> Result<BTreeMap<FileId, Option<SymbolId>>, FirstSliceError> {
    let mut modules = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.kind != EntityKind::Module {
            continue;
        }
        let Some(ContainerRef::File(id)) = entity.container else {
            continue;
        };
        let Some(file) = files.get(&id) else {
            continue;
        };
        if matches!(
            file.language.as_str(),
            "javascript" | "typescript" | "jsx" | "tsx"
        ) && entity.canonical_name == file.path
            && file
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| entity.evidence.source.as_ref() == Some(source))
        {
            modules
                .entry(id)
                .and_modify(|item| *item = None)
                .or_insert(Some(entity.id));
        }
    }
    Ok(modules)
}

fn latest_plan(
    document: &NormalizedIrDocument,
    sources: &[RustSourceInput],
    cancellation: &Cancellation,
) -> Result<(NormalizedIrDocument, LoadingSites), FirstSliceError> {
    let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
    plan.version = document.version;
    let mut snapshots = BTreeMap::new();
    for input in sources {
        check_cancellation(cancellation)?;
        if snapshots
            .insert(input.snapshot.file(), &input.snapshot)
            .is_some()
        {
            return Err(FirstSliceError::Identity);
        }
    }
    let mentions = mentions(document, &snapshots, cancellation)?;
    if mentions.mentions.is_empty() {
        return Ok((plan, Vec::new()));
    }
    let mut files = BTreeMap::new();
    for file in &document.files {
        check_cancellation(cancellation)?;
        files.insert(file.id, file);
    }
    let modules = modules(document, &files, cancellation)?;
    let mut loads = BTreeMap::new();
    for site in mentions.mentions {
        check_cancellation(cancellation)?;
        let Some(raw) =
            plain_source_value(site.value, site.snapshot).filter(|raw| plain_relative_url(raw))
        else {
            continue;
        };
        let Some((_, origin)) = gyp_source_files::authenticated(document, site.host, &snapshots)?
        else {
            continue;
        };
        if !contained_source(&origin, &site.value.source) {
            return Err(FirstSliceError::Identity);
        }
        let Some(relative) =
            gyp_source_files::target_path(site.snapshot.path(), raw, cancellation)?
        else {
            continue;
        };
        let target = target(document, &relative, &files, &snapshots, &modules)?;
        if let Some(target) = target
            .as_ref()
            .filter(|target| files[&target.file].language == "javascript")
        {
            loads.insert(
                site.carrier.id,
                LoadingSite {
                    script: target.source.clone(),
                    host: origin.clone(),
                    path: site.value.source.clone(),
                    path_fact: site.value.id,
                    element: site.carrier.id,
                    ordered_classic: site.ordered_classic,
                },
            );
        }
        append_link(&mut plan, &site, origin, target)?;
    }
    let mut pages = Vec::new();
    for mut active in mentions.active.into_values() {
        check_cancellation(cancellation)?;
        if active.len() < 2 && !active.iter().any(|element| loads.contains_key(&element.id)) {
            continue;
        }
        active.sort_unstable_by_key(|element| {
            let span = element.evidence.source.as_ref().map(SourceRef::span);
            span.map(|span| (span.start_byte(), span.end_byte()))
        });
        pages.try_reserve(1).map_err(|_| FirstSliceError::Limits)?;
        pages.push(
            active
                .into_iter()
                .map(|element| loads.remove(&element.id))
                .collect(),
        );
    }
    Ok((plan, pages))
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    sources: &[RustSourceInput],
    limits: &IrLimits,
    parse: &mut impl FnMut(
        &RustSourceInput,
    ) -> Result<
        Option<rootlight_adapter_treesitter::NativeClassicScriptNames>,
        FirstSliceError,
    >,
    cancellation: &Cancellation,
    admit_workspace: &mut impl FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let mut old = BTreeSet::new();
    for evidence in &document.provenance {
        check_cancellation(cancellation)?;
        if evidence.producer.name() == PRODUCER && evidence.rule.as_deref() == Some(RULE) {
            old.insert(evidence.id);
        }
    }
    if old.is_empty() && !document.files.iter().any(|file| file.language == "html") {
        return Ok(());
    }
    // The allocation bound covers the source lookups, projected facts and retained rows
    // together. The normalized quota below applies to the resulting document.
    let scratch = document
        .files
        .len()
        .checked_add(sources.len())
        .and_then(|count| count.checked_add(document.entities.len()))
        .and_then(|count| count.checked_mul(128))
        .and_then(|bytes| bytes.checked_add(old.len().checked_mul(8192)?))
        .and_then(|bytes| {
            bytes.checked_add(
                document
                    .occurrences
                    .iter()
                    .filter(|row| row.syntax_kind == SOURCE_VALUE)
                    .count()
                    .checked_mul(8192)?,
            )
        })
        .ok_or(FirstSliceError::Limits)?;
    let workspace = generation_neutral_workspace_bytes(document, || cancellation.check().is_ok())
        .map_err(|_| current_cancellation(cancellation).unwrap_or(FirstSliceError::Limits))?
        .checked_add(u64::try_from(scratch).map_err(|_| FirstSliceError::Limits)?)
        .ok_or(FirstSliceError::Limits)?;
    admit_workspace(workspace)?;
    let (mut plan, pages) = latest_plan(document, sources, cancellation)?;
    let mut js_inputs = BTreeMap::new();
    let mut largest_prefix = 0_u64;
    for page in &pages {
        check_cancellation(cancellation)?;
        let count = classic_prefix(page).count();
        if count < 2 {
            continue;
        }
        largest_prefix =
            largest_prefix.max(u64::try_from(count).map_err(|_| FirstSliceError::Limits)?);
        for site in classic_prefix(page) {
            check_cancellation(cancellation)?;
            js_inputs.insert(site.script.span().file(), site.script.span().end_byte());
        }
    }
    if !js_inputs.is_empty() {
        // Each authored token can contribute names, lookup rows and derived roles.
        let bytes_per_input_byte = largest_prefix
            .checked_mul(256)
            .and_then(|bytes| bytes.checked_add(384))
            .ok_or(FirstSliceError::Limits)?;
        let extra = js_inputs
            .values()
            .try_fold(0_u64, |sum, &bytes| {
                sum.checked_add(bytes.checked_mul(bytes_per_input_byte)?)
            })
            .ok_or(FirstSliceError::Limits)?;
        admit_workspace(
            workspace
                .checked_add(extra)
                .ok_or(FirstSliceError::Limits)?,
        )?;
    }
    classic_bindings::bind(document, &pages, sources, limits, parse, cancellation)?;
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    removed.version = document.version;
    for provenance in document
        .provenance
        .iter()
        .filter(|row| old.contains(&row.id))
    {
        check_cancellation(cancellation)?;
        removed.provenance.push(provenance.clone());
    }
    for occurrence in document
        .occurrences
        .iter()
        .filter(|row| old.contains(&row.provenance))
    {
        check_cancellation(cancellation)?;
        removed.occurrences.push(occurrence.clone());
    }
    for relation in document
        .relations
        .iter()
        .filter(|row| old.contains(&row.provenance))
    {
        check_cancellation(cancellation)?;
        removed.relations.push(relation.clone());
    }
    for gap in document
        .skipped_regions
        .iter()
        .filter(|row| old.contains(&row.provenance))
    {
        check_cancellation(cancellation)?;
        removed.skipped_regions.push(gap.clone());
    }
    measure_append_usage(document, limits, cancellation)?
        .checked_sub(measure_append_usage(&removed, limits, cancellation)?)
        .map_err(|error| map_ir_usage_error(error, cancellation))?
        .checked_add(measure_append_usage(&plan, limits, cancellation)?, limits)
        .map_err(|error| map_ir_usage_error(error, cancellation))?;
    document
        .provenance
        .try_reserve(plan.provenance.len())
        .map_err(|_| FirstSliceError::Limits)?;
    document
        .occurrences
        .try_reserve(plan.occurrences.len())
        .map_err(|_| FirstSliceError::Limits)?;
    document
        .relations
        .try_reserve(plan.relations.len())
        .map_err(|_| FirstSliceError::Limits)?;
    document
        .skipped_regions
        .try_reserve(plan.skipped_regions.len())
        .map_err(|_| FirstSliceError::Limits)?;
    check_cancellation(cancellation)?;
    document.provenance.retain(|row| !old.contains(&row.id));
    document
        .occurrences
        .retain(|row| !old.contains(&row.provenance));
    document
        .relations
        .retain(|row| !old.contains(&row.provenance));
    document
        .skipped_regions
        .retain(|row| !old.contains(&row.provenance));
    document.provenance.append(&mut plan.provenance);
    document.occurrences.append(&mut plan.occurrences);
    document.relations.append(&mut plan.relations);
    document.skipped_regions.append(&mut plan.skipped_regions);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_classic_scripts_bind_the_written_global_after_document_edits() {
        const LOADS: &str =
            r#"<!doctype html><script src="boot.js"></script><script src="use.js"></script>"#;
        const BLOCKED: &str = r#"<!doctype html><script src="boot.js"></script><script src="missing.js"></script><script src="use.js"></script>"#;
        const UNORDERED: &str =
            r#"<!doctype html><script src="boot.js" async></script><script src="use.js"></script>"#;
        const MODULE: &str = r#"<!doctype html><script src="boot.js" type="module"></script><script src="use.js"></script>"#;
        const REVERSED: &str =
            r#"<!doctype html><script src="use.js"></script><script src="boot.js"></script>"#;
        const REASSIGNED: &str = r#"<!doctype html><script src="boot.js"></script><script src="override.js"></script><script src="use.js"></script>"#;
        const COMPUTED_OVERRIDE: &str = r#"<!doctype html><script src="boot.js"></script><script src="computed.js"></script><script src="use.js"></script>"#;
        const LIBRARY: &str = "var Widget = function () {};\n";
        const CONSUMER: &str = "var result = (function () { return new Widget(); })();\n";
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        std::fs::write(root.join("boot.js"), LIBRARY).unwrap();
        std::fs::write(root.join("use.js"), CONSUMER).unwrap();
        std::fs::write(
            root.join("override.js"),
            "window.Widget = function () {};\n",
        )
        .unwrap();
        std::fs::write(
            root.join("computed.js"),
            "var key = 'Widget'; window[key] = function () {};\n",
        )
        .unwrap();
        std::fs::write(
            root.join("unreferenced.js"),
            "var Widget = function() {};\n",
        )
        .unwrap();
        let cancellation = Cancellation::new();
        let mut service = FirstSliceService::new(3).unwrap();

        for (markup, exact) in [
            (LOADS, true),
            (BLOCKED, false),
            (UNORDERED, false),
            (MODULE, false),
            (REVERSED, false),
            (REASSIGNED, false),
            (COMPUTED_OVERRIDE, false),
            (LOADS, true),
            (LOADS, true),
        ] {
            std::fs::write(root.join("index.html"), markup).unwrap();
            let run = service
                .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
                .unwrap();
            let snapshot = service.loaded_generation_snapshot(run.generation).unwrap();
            let graph = snapshot.document();
            let script = |path| {
                graph
                    .files
                    .iter()
                    .find(|file| file.path == path)
                    .unwrap()
                    .id
            };
            let source = script("use.js");
            let library = script("boot.js");
            let definitions = graph
                .occurrences
                .iter()
                .filter(|occurrence| {
                    occurrence.file == library
                        && occurrence.role == OccurrenceRole::Definition
                        && occurrence.source.span().start_byte() == 4
                        && occurrence.source.span().end_byte() == 10
                })
                .collect::<Vec<_>>();
            let [definition] = definitions.as_slice() else {
                panic!("expected one written top-level variable definition");
            };
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("expected the written binding identity");
            };
            let functions = graph
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == "<anonymous>"
                        && entity.container == Some(ContainerRef::Entity(symbol))
                })
                .collect::<Vec<_>>();
            let [initializer] = functions.as_slice() else {
                panic!("expected the written anonymous initializer for the variable");
            };
            let span = initializer.evidence.source.as_ref().unwrap().span();
            assert_eq!(span.file(), library);
            assert_eq!(
                &LIBRARY[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                "function () {}"
            );
            let token = u64::try_from(CONSUMER.find("Widget").unwrap()).unwrap();
            for (role, predicate, target) in [
                (
                    OccurrenceRole::Reference,
                    RelationPredicate::RefersTo,
                    symbol,
                ),
                (OccurrenceRole::Read, RelationPredicate::Reads, symbol),
                (
                    OccurrenceRole::CallSite,
                    RelationPredicate::Calls,
                    initializer.id,
                ),
            ] {
                let rows = graph
                    .occurrences
                    .iter()
                    .filter(|occurrence| {
                        occurrence.file == source
                            && occurrence.role == role
                            && occurrence.source.span().start_byte() == token
                            && occurrence.source.span().end_byte() == token + 6
                    })
                    .collect::<Vec<_>>();
                let [site] = rows.as_slice() else {
                    panic!("expected one {role:?} at the consumer identifier");
                };
                let edges = graph
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == RelationEndpoint::Occurrence(site.id)
                            && edge.predicate == predicate
                    })
                    .collect::<Vec<_>>();
                if exact {
                    assert_eq!(
                        site.target,
                        OccurrenceTarget::Resolved { symbol: target },
                        "{role:?} in {markup}"
                    );
                    let [edge] = edges.as_slice() else {
                        panic!("expected one exact browser binding relation");
                    };
                    assert_eq!(edge.object, RelationEndpoint::Entity(target));
                    assert_eq!(edge.evidence.source, site.evidence.source);
                } else {
                    assert!(
                        matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                        "{role:?} in {markup}"
                    );
                    assert!(edges.is_empty());
                }
            }
        }
    }

    const PAGE: &str = concat!(
        "<!doctype html><html><head>",
        "<script src=\"../scripts/live.js\"></script>",
        "<script type=\"module\" src=\"../scripts/missing.js\"></script>",
        "<script type=\"application/json\" src=\"../scripts/live.js\"></script>",
        "<script src=\"https://example.invalid/live.js\"></script>",
        "</head><body></body></html>",
    );

    #[test]
    fn published_script_sources_bind_only_exact_written_local_files() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        for name in ["pages", "pages/scripts", "scripts"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        for name in ["scripts/live.js", "pages/scripts/live.js"] {
            std::fs::write(root.join(name), "function written() {}\n").unwrap();
        }
        std::fs::write(
            root.join("pages/rebased.html"),
            r#"<!doctype html><html><head><base href="/assets/"><script src="../scripts/live.js"></script></head></html>"#,
        )
        .unwrap();
        let edited = PAGE.replacen("../scripts/live.js", "../scripts/lost.js", 1);
        let cancellation = Cancellation::new();
        let mut service = FirstSliceService::new(3).unwrap();
        for (source, linked) in [(PAGE, true), (edited.as_str(), false), (PAGE, true)] {
            std::fs::write(root.join("pages/index.html"), source).unwrap();
            let receipt = service.index_repository(root, &cancellation).unwrap();
            let snapshot = service
                .loaded_generation_snapshot(receipt.generation)
                .unwrap();
            let document = snapshot.document();
            let references = document
                .occurrences
                .iter()
                .filter(|row| row.syntax_kind == SCRIPT_REFERENCE)
                .collect::<Vec<_>>();
            let gap_offsets = document
                .skipped_regions
                .iter()
                .filter(|row| row.detail == UNAVAILABLE)
                .map(|row| row.source.span().start_byte())
                .collect::<BTreeSet<_>>();
            let missing = PAGE.find("../scripts/missing.js").unwrap() as u64;
            let control = PAGE.find("../scripts/live.js").unwrap() as u64;
            if linked {
                let [reference] = references.as_slice() else {
                    panic!("expected the single exact script reference");
                };
                assert_eq!(reference.source.span().start_byte(), control);
                let OccurrenceTarget::Resolved { symbol } = reference.target else {
                    panic!("expected the local module identity");
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|row| row.id == symbol)
                    .unwrap();
                assert_eq!(entity.canonical_name, "scripts/live.js");
                let Some(ContainerRef::File(file)) = entity.container else {
                    panic!("expected the source file owner");
                };
                assert!(document.relations.iter().any(|row| {
                    row.subject == RelationEndpoint::Occurrence(reference.id)
                        && row.predicate == RelationPredicate::RefersTo
                        && row.object == RelationEndpoint::Entity(symbol)
                        && row.evidence.source.as_ref() == Some(&reference.source)
                }));
                assert!(document.relations.iter().any(|row| {
                    row.subject == RelationEndpoint::File(reference.file)
                        && row.predicate == RelationPredicate::DependsOn
                        && row.object == RelationEndpoint::File(file)
                        && row.evidence.source.as_ref() == Some(&reference.source)
                }));
                assert_eq!(gap_offsets, BTreeSet::from([missing]));
            } else {
                assert!(references.is_empty());
                assert_eq!(gap_offsets, BTreeSet::from([control, missing]));
            }
        }
    }
}
