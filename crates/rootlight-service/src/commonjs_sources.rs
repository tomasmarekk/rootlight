//! Resolve written CommonJS specifiers against the retained repository files.

use super::*;
use rootlight_adapter_treesitter::NativeCommonJsPath;
use rootlight_ir::{
    Confidence, ContainerRef, EntityFlag, EntityVisibility, EvidenceKind, OccurrenceTarget,
    SymbolIdentityClaim, new_symbol_identity_claim_envelope,
};

pub(super) const REVISION: &[u8] = b"rootlight.commonjs-source-paths/2";
const PRODUCER: &str = "rootlight-commonjs-source-paths";
const RULE: &str = "commonjs.source-path/1";
const MODULE_IDENTITY: &[u8] = b"rootlight.commonjs-source-paths/1";

struct Package {
    source: SourceRef,
    commonjs: bool,
    main: Option<String>,
    node_types: bool,
    vitest_runner: bool,
}

fn package_for<'a>(
    path: &str,
    packages: &'a BTreeMap<&str, Option<Package>>,
    accepts: impl Fn(&Package) -> bool,
) -> Option<&'a Package> {
    let mut directory = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    loop {
        let candidate = under(directory, "package.json");
        if let Some(package) = packages.get(candidate.as_str()) {
            let package = package.as_ref()?;
            if accepts(package) {
                return Some(package);
            }
        }
        if directory.is_empty() {
            return None;
        }
        directory = directory.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
}

fn declared_dependency<'a>(
    manifest: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<&'a str> {
    ["dependencies", "devDependencies", "optionalDependencies"]
        .into_iter()
        .find_map(|section| manifest.get(section)?.get(name)?.as_str())
        .filter(|value| !value.is_empty())
}

fn supports_vitests_node_resolver(version: &str) -> bool {
    let version = version.trim_start_matches(['^', '~']);
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 3
        && parts[0] == "1"
        && parts[1..]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

struct TypeScriptConfig {
    source: SourceRef,
    module: Option<String>,
    types: Option<Vec<String>>,
    extends: Option<String>,
    include: Option<Vec<String>>,
    files: Option<Vec<String>>,
    excluded: bool,
    custom_type_roots: bool,
}

fn project_config(
    document: &NormalizedIrDocument,
    config: &FileRecord,
    snapshots: &BTreeMap<FileId, &SourceSnapshot>,
    limits: &IrLimits,
) -> Result<Option<TypeScriptConfig>, FirstSliceError> {
    let Some((snapshot, source)) = gyp_source_files::authenticated(document, config, snapshots)?
    else {
        return Ok(None);
    };
    if snapshot.content().len() > limits.max_string_bytes {
        return Ok(None);
    }
    let Ok(data) = serde_json::from_slice::<serde_json::Value>(snapshot.content()) else {
        return Ok(None);
    };
    let Some(object) = data.as_object() else {
        return Ok(None);
    };
    let compiler = object.get("compilerOptions");
    let strings = |value: &serde_json::Value| -> Option<Vec<String>> {
        value
            .as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect()
    };
    let Some(types) = compiler
        .and_then(|options| options.get("types"))
        .map(strings)
        .map_or(Some(None), |value| value.map(Some))
    else {
        return Ok(None);
    };
    let Some(include) = object
        .get("include")
        .map(strings)
        .map_or(Some(None), |value| value.map(Some))
    else {
        return Ok(None);
    };
    let Some(files) = object
        .get("files")
        .map(strings)
        .map_or(Some(None), |value| value.map(Some))
    else {
        return Ok(None);
    };
    let Some(extends) = object
        .get("extends")
        .map(|value| value.as_str().map(str::to_owned))
        .map_or(Some(None), |value| value.map(Some))
    else {
        return Ok(None);
    };
    Ok(Some(TypeScriptConfig {
        source,
        module: compiler
            .and_then(|options| options.get("module"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        types,
        extends,
        include,
        files,
        excluded: object
            .get("exclude")
            .is_some_and(|value| !value.as_array().is_some_and(Vec::is_empty)),
        custom_type_roots: compiler.is_some_and(|options| options.get("typeRoots").is_some()),
    }))
}

fn vitest_importer<'a>(
    document: &'a NormalizedIrDocument,
    module: SymbolId,
    directory: &str,
    files: &BTreeMap<FileId, &'a FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<&'a FileRecord>, FirstSliceError> {
    for relation in &document.relations {
        check_cancellation(cancellation)?;
        if relation.predicate != RelationPredicate::Imports
            || relation.object != RelationEndpoint::Entity(module)
        {
            continue;
        }
        let RelationEndpoint::File(file) = relation.subject else {
            continue;
        };
        let Some(file) = files.get(&file).copied() else {
            continue;
        };
        let (parent, name) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
        if parent == directory
            && [".spec.ts", ".test.ts", ".spec.tsx", ".test.tsx"]
                .iter()
                .any(|extension| name.ends_with(extension))
            && relation.evidence.source.as_ref().is_some_and(|source| {
                source.span().file() == file.id && source.content_hash() == file.content_hash
            })
        {
            return Ok(Some(file));
        }
    }
    Ok(None)
}

struct TypeScriptAuthorityInputs<'a> {
    document: &'a NormalizedIrDocument,
    files: &'a BTreeMap<&'a str, &'a FileRecord>,
    files_by_id: &'a BTreeMap<FileId, &'a FileRecord>,
    snapshots: &'a BTreeMap<FileId, &'a SourceSnapshot>,
    packages: &'a BTreeMap<&'a str, Option<Package>>,
    limits: &'a IrLimits,
    cancellation: &'a Cancellation,
}

fn typescript_authorities(
    inputs: &TypeScriptAuthorityInputs<'_>,
    file: &FileRecord,
    enclosing: Option<SymbolId>,
) -> Result<Option<Vec<SourceRef>>, FirstSliceError> {
    let &TypeScriptAuthorityInputs {
        document,
        files,
        files_by_id,
        snapshots,
        packages,
        limits,
        cancellation,
    } = inputs;
    let Some(types_package) = package_for(&file.path, packages, |package| package.node_types)
    else {
        return Ok(None);
    };
    let (directory, leaf) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
    let Some(config) = files
        .get(under(directory, "tsconfig.json").as_str())
        .copied()
    else {
        return Ok(None);
    };
    let Some(mut authored) = project_config(document, config, snapshots, limits)? else {
        return Ok(None);
    };
    // Admit the local source set only when the file is named or its directory is explicitly selected.
    let matches_leaf = |entry: &String| entry == leaf || entry.strip_prefix("./") == Some(leaf);
    if authored.excluded
        || !(authored
            .files
            .as_ref()
            .is_some_and(|items| items.iter().any(matches_leaf))
            || authored.include.as_ref().is_some_and(|items| {
                items.iter().any(|entry| {
                    matches!(entry.as_str(), "." | "./" | "**/*") || matches_leaf(entry)
                })
            }))
    {
        return Ok(None);
    }
    let mut authorities = vec![types_package.source.clone()];
    let mut module = None;
    let mut types = None;
    let mut config = config;
    let mut seen = BTreeSet::new();
    loop {
        check_cancellation(cancellation)?;
        if authored.excluded
            || authored.custom_type_roots
            || !seen.insert(config.id)
            || seen.len() > 16
        {
            return Ok(None);
        }
        authorities.push(authored.source);
        module = module.or(authored.module);
        types = types.or(authored.types);
        let Some(parent) = authored.extends else {
            break;
        };
        if !(parent.starts_with("./") || parent.starts_with("../")) {
            return Ok(None);
        }
        let Some((captured, _)) = gyp_source_files::authenticated(document, config, snapshots)?
        else {
            return Ok(None);
        };
        let Some(parent) = gyp_source_files::target_path(captured.path(), &parent, cancellation)?
        else {
            return Ok(None);
        };
        let Some(next) = files
            .get(parent.as_str())
            .or_else(|| files.get(format!("{}.json", parent.as_str()).as_str()))
            .copied()
        else {
            return Ok(None);
        };
        config = next;
        let Some(next) = project_config(document, config, snapshots, limits)? else {
            return Ok(None);
        };
        authored = next;
    }
    let Some(types) = types.filter(|types| types.iter().any(|name| name == "node")) else {
        return Ok(None);
    };
    if module.is_some_and(|module| module.eq_ignore_ascii_case("commonjs")) {
        return Ok(Some(authorities));
    }
    let (Some(module), Some(runner)) = (
        enclosing,
        package_for(&file.path, packages, |package| package.vitest_runner),
    ) else {
        return Ok(None);
    };
    if !types.iter().any(|name| name == "vitest/globals") {
        return Ok(None);
    }
    let Some(importer) = vitest_importer(document, module, directory, files_by_id, cancellation)?
    else {
        return Ok(None);
    };
    let Some((_, importer_source)) =
        gyp_source_files::authenticated(document, importer, snapshots)?
    else {
        return Ok(None);
    };
    authorities.extend([runner.source.clone(), importer_source]);
    Ok(Some(authorities))
}

fn under(directory: &str, leaf: &str) -> String {
    if directory.is_empty() {
        leaf.to_owned()
    } else {
        format!("{directory}/{leaf}")
    }
}

fn lookup_file<'a>(path: &str, files: &BTreeMap<&str, &'a FileRecord>) -> Option<&'a FileRecord> {
    if let Some(file) = files.get(path) {
        return Some(file);
    }
    [".js", ".json", ".node"]
        .into_iter()
        .find_map(|extension| files.get(format!("{path}{extension}").as_str()).copied())
}

fn lookup_index<'a>(path: &str, files: &BTreeMap<&str, &'a FileRecord>) -> Option<&'a FileRecord> {
    ["index.js", "index.json", "index.node"]
        .into_iter()
        .find_map(|leaf| files.get(under(path, leaf).as_str()).copied())
}

fn local_target<'a>(
    importer: &RelativePath,
    literal: &str,
    files: &BTreeMap<&str, &'a FileRecord>,
    packages: &BTreeMap<&str, Option<Package>>,
    cancellation: &Cancellation,
) -> Result<(Option<&'a FileRecord>, Option<SourceRef>), FirstSliceError> {
    let Some(path) = gyp_source_files::target_path(importer, literal, cancellation)? else {
        return Ok((None, None));
    };
    if !literal.ends_with('/')
        && let Some(file) = lookup_file(path.as_str(), files)
    {
        return Ok((Some(file), None));
    }
    let package_path = under(path.as_str(), "package.json");
    let mut authority = None;
    if let Some(package) = packages.get(package_path.as_str()) {
        let Some(package) = package else {
            return Ok((None, None));
        };
        authority = Some(package.source.clone());
        if let Some(main) = &package.main {
            let package_path = RelativePath::parse(Path::new(&package_path))
                .map_err(|_| FirstSliceError::Identity)?;
            if let Some(main) = gyp_source_files::target_path(&package_path, main, cancellation)?
                && let Some(file) =
                    lookup_file(main.as_str(), files).or_else(|| lookup_index(main.as_str(), files))
            {
                return Ok((Some(file), authority));
            }
        }
    }
    Ok((lookup_index(path.as_str(), files), authority))
}

fn provenance(
    source: &SourceRef,
    inputs: Vec<SourceRef>,
    parents: Vec<FactRef>,
    language: &str,
) -> Result<ProvenanceRecord, FirstSliceError> {
    let context = first_slice_build_context();
    let mut record = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: source.repository(),
        generation: source.generation(),
        producer_kind: ProducerKind::Rule,
        producer: ProducerIdentity::new(PRODUCER, "1", context)
            .map_err(|_| FirstSliceError::Identity)?,
        binary_digest: content_hash(REVISION),
        frontend_version: None,
        language: language.to_owned(),
        tier: AnalysisTier::TierD,
        build_context: BuildContextIdentity::new(context),
        input_sources: inputs,
        evidence_sources: vec![source.clone()],
        derivation_parents: parents,
        rule: Some(RULE.to_owned()),
    };
    record.id = derive_provenance_record_id(&record).map_err(|_| FirstSliceError::Identity)?;
    Ok(record)
}

fn relation(
    source: &SourceRef,
    evidence: FactEvidence,
    provenance: FactId,
    subject: RelationEndpoint,
    predicate: RelationPredicate,
    object: RelationEndpoint,
) -> Result<RelationRecord, FirstSliceError> {
    let mut record = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: source.repository(),
        generation: source.generation(),
        subject,
        predicate,
        object,
        confidence: Confidence::new(1000).map_err(|_| FirstSliceError::Identity)?,
        evidence_kind: EvidenceKind::Derived,
        provenance,
        evidence,
    };
    record.id = derive_relation_record_id(&record).map_err(|_| FirstSliceError::Identity)?;
    Ok(record)
}

fn module_for_file(
    plan: &mut NormalizedIrDocument,
    file: &FileRecord,
    source: &SourceRef,
) -> Result<SymbolId, FirstSliceError> {
    let context = first_slice_build_context();
    let mut claim = SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository: source.repository(),
        language: "javascript".to_owned(),
        kind: EntityKind::Module,
        container: Some(ContainerRef::File(file.id)),
        container_identity: file.id.as_bytes().to_vec(),
        declared_identity: file.path.clone(),
        signature_discriminator: MODULE_IDENTITY.to_vec(),
        build_context_discriminator: context.as_bytes().to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    let parents = vec![FactRef::File(file.id)];
    let proof = provenance(source, vec![source.clone()], parents.clone(), "javascript")?;
    let evidence = FactEvidence {
        source: Some(source.clone()),
        derivation: parents,
    };
    plan.entities.push(EntityRecord {
        id: claim.symbol,
        repository: source.repository(),
        generation: source.generation(),
        kind: EntityKind::Module,
        language: claim.language.clone(),
        tier: AnalysisTier::TierD,
        canonical_name: file.path.clone(),
        display_name: file.path.clone(),
        qualified_name: file.path.clone(),
        container: claim.container,
        visibility: EntityVisibility::Unknown,
        flags: vec![EntityFlag::Synthetic],
        provenance: proof.id,
        evidence: evidence.clone(),
    });
    plan.extensions.push(
        new_symbol_identity_claim_envelope(&claim, source.generation(), proof.id, source.clone())
            .map_err(|_| FirstSliceError::Identity)?,
    );
    plan.relations.push(relation(
        source,
        evidence,
        proof.id,
        RelationEndpoint::File(file.id),
        RelationPredicate::Contains,
        RelationEndpoint::Entity(claim.symbol),
    )?);
    plan.provenance.push(proof);
    Ok(claim.symbol)
}

enum PathUse {
    Load,
    Resolve,
    TypeScriptResolve,
}

fn append_site(
    plan: &mut NormalizedIrDocument,
    source: SourceRef,
    enclosing: Option<SymbolId>,
    spelling_hash: ContentHash,
    usage: PathUse,
    mut inputs: Vec<SourceRef>,
    target: Option<SymbolId>,
) -> Result<(), FirstSliceError> {
    let file = source.span().file();
    let (role, syntax, language) = match usage {
        PathUse::Load => (
            OccurrenceRole::ImportUse,
            "javascript.commonjs_require.import",
            "javascript",
        ),
        PathUse::Resolve => (
            OccurrenceRole::Reference,
            "javascript.commonjs_resolve.reference",
            "javascript",
        ),
        PathUse::TypeScriptResolve => (
            OccurrenceRole::Reference,
            "typescript.node_resolve.reference",
            "typescript",
        ),
    };
    inputs.sort_unstable();
    inputs.dedup();
    let mut parents: Vec<_> = inputs
        .iter()
        .map(|input| FactRef::File(input.span().file()))
        .collect();
    if let Some(symbol) = target {
        parents.push(FactRef::Entity(symbol));
    }
    parents.sort_unstable();
    parents.dedup();
    let proof = provenance(&source, inputs, parents.clone(), language)?;
    let evidence = FactEvidence {
        source: Some(source.clone()),
        derivation: parents,
    };
    let mut occurrence = OccurrenceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: source.repository(),
        generation: source.generation(),
        file,
        source: source.clone(),
        role,
        enclosing,
        target: target.map_or(
            OccurrenceTarget::Unresolved {
                text_hash: spelling_hash,
            },
            |symbol| OccurrenceTarget::Resolved { symbol },
        ),
        syntactic_text_hash: spelling_hash,
        syntax_kind: syntax.to_owned(),
        provenance: proof.id,
        evidence: evidence.clone(),
        confidence: Confidence::new(if target.is_some() { 1000 } else { 0 })
            .map_err(|_| FirstSliceError::Identity)?,
    };
    occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence)
        .map_err(|_| FirstSliceError::Identity)?;
    if let Some(symbol) = target {
        plan.relations.push(relation(
            &source,
            evidence.clone(),
            proof.id,
            RelationEndpoint::Occurrence(occurrence.id),
            RelationPredicate::RefersTo,
            RelationEndpoint::Entity(symbol),
        )?);
        if role == OccurrenceRole::ImportUse {
            plan.relations.push(relation(
                &source,
                evidence,
                proof.id,
                RelationEndpoint::File(file),
                RelationPredicate::Imports,
                RelationEndpoint::Entity(symbol),
            )?);
        }
    } else {
        let mut gap = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: source.repository(),
            generation: source.generation(),
            source: source.clone(),
            domain: IrFactDomain::Relations,
            reason: SkippedRegionReason::UnsupportedConstruct,
            detail: "commonjs-local-target-unavailable".to_owned(),
            provenance: proof.id,
            evidence,
        };
        gap.id = derive_skipped_region_id(&gap).map_err(|_| FirstSliceError::Identity)?;
        plan.skipped_regions.push(gap);
    }
    plan.provenance.push(proof);
    plan.occurrences.push(occurrence);
    Ok(())
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    sources: &[RustSourceInput],
    parse: &mut impl FnMut(
        &RustSourceInput,
        &str,
    ) -> Result<Option<Vec<NativeCommonJsPath>>, FirstSliceError>,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admit_workspace: &mut impl FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let mut old = BTreeSet::new();
    for row in &document.provenance {
        check_cancellation(cancellation)?;
        if row.producer.name() == PRODUCER && row.rule.as_deref() == Some(RULE) {
            old.insert(row.id);
        }
    }
    let mut candidates = Vec::new();
    let mut source_bytes = 0u64;
    for input in sources {
        check_cancellation(cancellation)?;
        let path = input.snapshot.path().as_str();
        if !input.generated
            && input.encoding == "utf-8"
            && (path.ends_with(".js")
                || path.ends_with(".cjs")
                || path.ends_with(".ts")
                || path.ends_with(".tsx"))
            && (input
                .snapshot
                .content()
                .windows(b"require".len())
                .any(|window| window == b"require")
                || input
                    .snapshot
                    .content()
                    .windows(2)
                    .any(|window| window == b"\\u"))
        {
            candidates
                .try_reserve(1)
                .map_err(|_| FirstSliceError::Limits)?;
            candidates.push(input);
            source_bytes = source_bytes
                .checked_add(
                    u64::try_from(input.snapshot.content().len())
                        .map_err(|_| FirstSliceError::Limits)?,
                )
                .ok_or(FirstSliceError::Limits)?;
        }
    }
    if candidates.is_empty() && old.is_empty() {
        return Ok(());
    }
    let workspace =
        generation_neutral_workspace_bytes(document, || cancellation.check().is_ok())
            .map_err(|_| current_cancellation(cancellation).unwrap_or(FirstSliceError::Limits))?;
    let extra = source_bytes
        .checked_mul(112)
        .and_then(|bytes| {
            bytes.checked_add(u64::try_from(document.files.len()).ok()?.checked_mul(384)?)
        })
        .ok_or(FirstSliceError::Limits)?;
    admit_workspace(
        workspace
            .checked_add(extra)
            .ok_or(FirstSliceError::Limits)?,
    )?;
    let languages: BTreeMap<_, _> = document.files.iter().map(|file| (file.id, file)).collect();
    let files: BTreeMap<_, _> = document
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let snapshots: BTreeMap<_, _> = sources
        .iter()
        .map(|input| (input.snapshot.file(), &input.snapshot))
        .collect();
    let mut packages = BTreeMap::new();
    for (&path, file) in &files {
        check_cancellation(cancellation)?;
        if path.rsplit('/').next() != Some("package.json") {
            continue;
        }
        let package = gyp_source_files::authenticated(document, file, &snapshots)?.and_then(
            |(snapshot, source)| {
                if snapshot.content().len() > limits.max_string_bytes {
                    return None;
                }
                let object: serde_json::Value = serde_json::from_slice(snapshot.content()).ok()?;
                let object = object.as_object()?;
                Some(Package {
                    source,
                    commonjs: object
                        .get("type")
                        .is_none_or(|value| value.as_str() == Some("commonjs")),
                    main: object
                        .get("main")
                        .and_then(serde_json::Value::as_str)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned),
                    node_types: declared_dependency(object, "@types/node").is_some(),
                    vitest_runner: declared_dependency(object, "vitest")
                        .is_some_and(supports_vitests_node_resolver),
                })
            },
        );
        packages.insert(path, package);
    }
    let mut modules = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.kind == EntityKind::Module
            && !old.contains(&entity.provenance)
            && let Some(ContainerRef::File(file)) = entity.container
            && languages.get(&file).is_some_and(|row| {
                entity.canonical_name == row.path
                    && entity.evidence.source.as_ref() == row.evidence.source.as_ref()
            })
        {
            modules
                .entry(file)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(entity.id));
        }
    }
    let host_modules = modules.clone();
    let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
    plan.version = document.version;
    for input in candidates {
        check_cancellation(cancellation)?;
        let Some(file) = languages
            .get(&input.snapshot.file())
            .copied()
            .filter(|file| matches!(file.language.as_str(), "javascript" | "typescript"))
        else {
            continue;
        };
        let enclosing = host_modules.get(&file.id).copied().flatten();
        let typescript = file.language == "typescript";
        let mut host_authorities = if typescript {
            let inputs = TypeScriptAuthorityInputs {
                document,
                files: &files,
                files_by_id: &languages,
                snapshots: &snapshots,
                packages: &packages,
                limits,
                cancellation,
            };
            let Some(authorities) = typescript_authorities(&inputs, file, enclosing)? else {
                continue;
            };
            authorities
        } else {
            let package = package_for(&file.path, &packages, |_| true);
            let commonjs = file.path.ends_with(".cjs")
                || (file.path.ends_with(".js") && package.is_some_and(|package| package.commonjs));
            if !commonjs {
                continue;
            }
            package.map(|row| row.source.clone()).into_iter().collect()
        };
        let Some((snapshot, origin)) = gyp_source_files::authenticated(document, file, &snapshots)?
        else {
            continue;
        };
        host_authorities.push(origin);
        let Some(paths) = parse(input, &file.language)? else {
            continue;
        };
        for path in paths {
            check_cancellation(cancellation)?;
            let usage = match (typescript, path.loads) {
                (true, true) => continue,
                (true, false) => PathUse::TypeScriptResolve,
                (false, true) => PathUse::Load,
                (false, false) => PathUse::Resolve,
            };
            let literal = snapshot
                .content()
                .get(path.literal.clone())
                .and_then(|literal| std::str::from_utf8(literal).ok())
                .ok_or(FirstSliceError::Identity)?;
            let (decoded, _) =
                rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                    literal,
                    limits.max_string_bytes,
                    cancellation,
                )
                .map_err(|_| {
                    current_cancellation(cancellation).unwrap_or(FirstSliceError::Adapter)
                })?;
            let Some(decoded) =
                decoded.filter(|value| value.starts_with("./") || value.starts_with("../"))
            else {
                continue;
            };
            let source = SourceRef::new(
                document.repository,
                document.generation,
                SourceSpan::new(
                    file.id,
                    u64::try_from(path.literal.start).map_err(|_| FirstSliceError::Limits)?,
                    u64::try_from(path.literal.end).map_err(|_| FirstSliceError::Limits)?,
                )
                .map_err(|_| FirstSliceError::Identity)?,
                file.content_hash,
                None,
            );
            let (target, redirect) =
                local_target(snapshot.path(), &decoded, &files, &packages, cancellation)?;
            let mut authorities = host_authorities.clone();
            authorities.extend(redirect);
            let mut resolved = None;
            if let Some(target) = target
                && let Some((_, target_source)) =
                    gyp_source_files::authenticated(document, target, &snapshots)?
            {
                let module = if let Some(current) = modules.get(&target.id) {
                    *current
                } else {
                    let created = module_for_file(&mut plan, target, &target_source)?;
                    modules.insert(target.id, Some(created));
                    Some(created)
                };
                authorities.push(target_source);
                resolved = module;
            }
            append_site(
                &mut plan,
                source,
                enclosing,
                content_hash(literal.as_bytes()),
                usage,
                authorities,
                resolved,
            )?;
        }
    }
    replace(document, plan, &old, limits, cancellation)
}

fn replace(
    document: &mut NormalizedIrDocument,
    mut plan: NormalizedIrDocument,
    old: &BTreeSet<FactId>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    removed.version = document.version;
    let current = measure_append_usage(document, limits, cancellation)?;
    macro_rules! removed {
        ($field:ident, $key:ident) => {
            for record in &document.$field {
                check_cancellation(cancellation)?;
                if old.contains(&record.$key) {
                    removed.$field.push(record.clone());
                }
            }
            document
                .$field
                .try_reserve(plan.$field.len())
                .map_err(|_| FirstSliceError::Limits)?;
        };
    }
    removed!(provenance, id);
    removed!(entities, provenance);
    removed!(extensions, provenance);
    removed!(relations, provenance);
    removed!(occurrences, provenance);
    removed!(skipped_regions, provenance);
    current
        .checked_sub(measure_append_usage(&removed, limits, cancellation)?)
        .map_err(|error| map_ir_usage_error(error, cancellation))?
        .checked_add(measure_append_usage(&plan, limits, cancellation)?, limits)
        .map_err(|error| map_ir_usage_error(error, cancellation))?;
    check_cancellation(cancellation)?;
    macro_rules! publish {
        ($field:ident, $key:ident) => {
            document.$field.retain(|record| !old.contains(&record.$key));
            document.$field.append(&mut plan.$field);
        };
    }
    publish!(provenance, id);
    publish!(entities, provenance);
    publish!(extensions, provenance);
    publish!(relations, provenance);
    publish!(occurrences, provenance);
    publish!(skipped_regions, provenance);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rootlight_runtime::RuntimePaths;

    use super::*;
    use crate::tests::durable_test_tempdir;

    #[test]
    fn writes_node_path_reference_only_in_the_declared_typescript_test_context() {
        const HELPER: &str =
            "export function path() { return require.resolve('./settings.json'); }\n";
        const TEST: &str = "import { path } from './helper'; import { shadow } from './shadow'; path(); shadow();\n";
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        fs::write(
            root.join("package.json"),
            r#"{"type":"module","devDependencies":{"@types/node":"^20.1.0","vitest":"^1.0.7"}}"#,
        )
        .unwrap();
        fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"module":"ESNext","types":["node","vitest/globals"]},"include":["."]}"#,
        ).unwrap();
        fs::write(root.join("settings.json"), r#"{"version":1}"#).unwrap();
        fs::write(root.join("helper.ts"), HELPER).unwrap();
        fs::write(root.join("unreached.ts"), HELPER).unwrap();
        fs::write(
            root.join("shadow.ts"),
            "export function shadow(require: any) { return require.resolve('./settings.json'); }\n",
        )
        .unwrap();
        let spec = root.join("entry.spec.ts");
        fs::write(&spec, TEST).unwrap();
        let cancellation = Cancellation::new();
        let project_runs = Arc::new(AtomicUsize::new(0));
        let project_analyzer =
            crate::tests::typescript_calls::member_calls::source_project(Arc::clone(&project_runs));
        let mut service = FirstSliceService::new_with_storage(
            4,
            MAX_RETAINED_SOURCE_BYTES,
            None,
            Some(project_analyzer),
        )
        .unwrap();
        let observe = |doc: &NormalizedIrDocument| {
            let sites: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| site.syntax_kind == "typescript.node_resolve.reference")
                .collect();
            let [site] = sites.as_slice() else {
                let imports: Vec<_> = doc
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Imports)
                    .collect();
                let modules: Vec<_> = doc
                    .entities
                    .iter()
                    .filter(|row| row.kind == EntityKind::Module)
                    .collect();
                panic!(
                    "one declared TypeScript Node path: {sites:?}; imports: {imports:?}; modules: {modules:?}"
                );
            };
            let host = doc
                .files
                .iter()
                .find(|file| file.path == "helper.ts")
                .unwrap();
            let target = doc
                .files
                .iter()
                .find(|file| file.path == "settings.json")
                .unwrap();
            let start = u64::try_from(HELPER.find("'./settings.json'").unwrap()).unwrap();
            let end = start + u64::try_from("'./settings.json'".len()).unwrap();
            assert_eq!(
                site.source.span(),
                SourceSpan::new(host.id, start, end).unwrap()
            );
            assert_eq!(site.role, OccurrenceRole::Reference);
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("resolved Node path required");
            };
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(
                (entity.kind, entity.container),
                (EntityKind::Module, Some(ContainerRef::File(target.id)))
            );
            let relations: Vec<_> = doc
                .relations
                .iter()
                .filter(|edge| edge.evidence.source.as_ref() == Some(&site.source))
                .collect();
            let [reference] = relations.as_slice() else {
                panic!("one source path relation: {relations:?}");
            };
            assert_eq!(
                (reference.subject, reference.predicate, reference.object),
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                    RelationEndpoint::Entity(symbol)
                ),
            );
            symbol
        };
        let initial = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        assert!(project_runs.load(Ordering::Relaxed) > 0);
        let first = service
            .loaded_generation_snapshot(initial.generation)
            .unwrap();
        let symbol = observe(first.document());
        drop(first);
        fs::write(&spec, "export {};\n").unwrap();
        let edit = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        let edited = service.loaded_generation_snapshot(edit.generation).unwrap();
        assert!(
            edited
                .document()
                .occurrences
                .iter()
                .all(|site| site.syntax_kind != "typescript.node_resolve.reference")
        );
        drop(edited);
        fs::write(&spec, TEST).unwrap();
        let restore = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        let restored = service
            .loaded_generation_snapshot(restore.generation)
            .unwrap();
        assert_eq!(observe(restored.document()), symbol);
    }

    #[test]
    fn written_commonjs_paths_survive_deep_edits_and_reopen() {
        const PACKAGE: &str = r#"{"type":"commonjs"}"#;
        const HOST: &str = concat!(
            "// source prefix λ\r\n",
            "const a = require('./code');\r\n",
            "const b = require('./data.json');\r\n",
            "const c = require('./nested');\r\n",
            "const d = require('./absent');\r\n",
            "const e = require.resolve('./data.json');\r\n",
        );
        let project = durable_test_tempdir();
        let root = project.path();
        let package = root.join("package.json");
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(&package, PACKAGE).unwrap();
        fs::write(root.join("use.js"), HOST).unwrap();
        fs::write(root.join("code.js"), "module.exports = 1;\n").unwrap();
        fs::write(root.join("data.json"), r#"{"version":1}"#).unwrap();
        fs::write(root.join("nested/package.json"), r#"{"main":"entry.js"}"#).unwrap();
        fs::write(root.join("nested/entry.js"), "module.exports = 2;\n").unwrap();
        fs::write(
            root.join("shadow.js"),
            "function local(require) { return require('./code'); }\n",
        )
        .unwrap();
        fs::write(
            root.join("esm.js"),
            "export const entry = require('./code');\n",
        )
        .unwrap();
        fs::write(
            root.join("mutation.js"),
            "require = custom; const entry = require('./code');\n",
        )
        .unwrap();
        let state = durable_test_tempdir();
        let paths =
            RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
        paths.prepare_owner().unwrap();
        let cancellation = Cancellation::new();
        let open = || FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
        let mut service = open();
        let first = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        let observe = |doc: &NormalizedIrDocument| {
            let host = doc.files.iter().find(|file| file.path == "use.js").unwrap();
            let sites: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| site.syntax_kind.starts_with("javascript.commonjs_"))
                .collect();
            assert_eq!(sites.len(), 5);
            let mut observed = Vec::new();
            for (written, last, expected, imports) in [
                ("'./code'", false, Some("code.js"), true),
                ("'./data.json'", false, Some("data.json"), true),
                ("'./nested'", false, Some("nested/entry.js"), true),
                ("'./absent'", false, None, true),
                ("'./data.json'", true, Some("data.json"), false),
            ] {
                let position = if last {
                    HOST.rfind(written)
                } else {
                    HOST.find(written)
                }
                .unwrap();
                let start = u64::try_from(position).unwrap();
                let end = start + u64::try_from(written.len()).unwrap();
                let matches: Vec<_> = sites
                    .iter()
                    .filter(|site| {
                        site.file == host.id
                            && (
                                site.source.span().start_byte(),
                                site.source.span().end_byte(),
                            ) == (start, end)
                    })
                    .collect();
                let [site] = matches.as_slice() else {
                    panic!("one CommonJS operand {written}");
                };
                assert_eq!(
                    site.role,
                    if imports {
                        OccurrenceRole::ImportUse
                    } else {
                        OccurrenceRole::Reference
                    }
                );
                assert_eq!(site.source.content_hash(), host.content_hash);
                let relations: Vec<_> = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Imports
                            && edge.subject == RelationEndpoint::File(host.id)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .collect();
                if let Some(expected) = expected {
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("missing target for {written}");
                    };
                    let entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    let target = doc.files.iter().find(|file| file.path == expected).unwrap();
                    assert_eq!(
                        (entity.kind, entity.container),
                        (EntityKind::Module, Some(ContainerRef::File(target.id)))
                    );
                    assert_eq!(relations.len(), usize::from(imports));
                    if let Some(edge) = relations.first() {
                        assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                    }
                    observed.push(symbol);
                } else {
                    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
                    assert!(relations.is_empty());
                }
            }
            observed
        };
        let initial = service
            .loaded_generation_snapshot(first.generation)
            .unwrap();
        let names = observe(initial.document());
        drop(initial);
        drop(service);
        let mut service = open();
        let reopened = service
            .loaded_generation_snapshot(first.generation)
            .unwrap();
        assert_eq!(observe(reopened.document()), names);
        drop(reopened);
        fs::write(&package, r#"{"type":"module"}"#).unwrap();
        let edit = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        let changed = service.loaded_generation_snapshot(edit.generation).unwrap();
        assert!(
            changed
                .document()
                .occurrences
                .iter()
                .all(|site| !site.syntax_kind.starts_with("javascript.commonjs_"))
        );
        drop(changed);
        fs::write(&package, PACKAGE).unwrap();
        let restore = service
            .index_repository_with_mode(root, FirstSliceIndexMode::Deep, &cancellation)
            .unwrap();
        let restored = service
            .loaded_generation_snapshot(restore.generation)
            .unwrap();
        assert_eq!(observe(restored.document()), names);
    }
}
