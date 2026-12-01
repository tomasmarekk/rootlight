//! Input-owned correlation for compiler observations and virtual host lookups.
//! Positive identities come exclusively from the request; absence is scoped to
//! that capture and cannot authenticate an intended external build environment.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use rootlight_cancel::Cancellation;
use serde::Serialize;
use serde_json::{Map, Value};

use super::*;

mod aliased_imports;
mod default_function;
mod export_equals_named_types;
mod package_context;
mod vue_template;

mod augmented_reexports;
mod direct_imported_class;
mod direct_imported_function;
mod explicit_interface_reexports;
mod project_type_references;
mod star_reexports;

const PROJECT_ROOT: &str = "/__rootlight_project__";
const TOOL_ROOT: &str = "/__rootlight_tool__";
const PROJECT_PREFIX: &str = "/__rootlight_project__/";
const LIBRARY_ROOT: &str = "/__rootlight_tool__/lib";
const LIBRARY_PREFIX: &str = "/__rootlight_tool__/lib/";
const MAX_SOURCE_FILES: usize = 4096;
const MAX_LIBRARIES: usize = 512;
const MAX_PROGRAM_FILES: usize = 8192;
const MAX_PROGRAMS: usize = 16;
const MAX_IMPORTS: usize = 262_144;
const MAX_JSX_BINDINGS: usize = 4096;
const MAX_LIBRARY_KEYS: usize = 4096;
const MAX_LOCAL_KEYS: usize = 4096;
const MAX_UMD_TYPE_BINDINGS: usize = 4096;
const MAX_EXPORT_EQUALS_BINDINGS: usize = 4096;
const MAX_UMD_CONSTRUCTOR_ALIAS_BINDINGS: usize = 4096;
const MAX_PACKAGE_GLOBAL_CALLS: usize = 8192;
const MAX_OPTIONS_DEPTH: usize = 32;
// The options object starts four container levels below the outer wire packet.
const MAX_PACKET_DEPTH: usize = MAX_OPTIONS_DEPTH + 4;
const MAX_OPTIONS_BYTES: usize = 1024 * 1024;

struct Input<'a> {
    text: &'a str,
    file_id: Option<&'a str>,
    hash: &'a str,
    sha256: Option<&'a str>,
    origin: TypeScriptProgramOrigin,
}

struct Inventory<'a> {
    files: BTreeMap<String, Input<'a>>,
    directories: BTreeSet<String>,
    package: Option<package_context::Context<'a>>,
}

impl<'a> Inventory<'a> {
    fn new(
        request: &'a TypeScriptProgramRequest,
        captured_sources: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, TypeScriptProgramError> {
        let mut inventory = Self {
            files: BTreeMap::new(),
            directories: BTreeSet::new(),
            package: None,
        };
        inventory.directories.insert(PROJECT_ROOT.to_owned());
        inventory.directories.insert(TOOL_ROOT.to_owned());
        inventory.directories.insert(format!("{TOOL_ROOT}/lib"));
        for source in &request.sources {
            inventory.insert(
                format!("{PROJECT_ROOT}/{}", source.path),
                Input {
                    text: &source.text,
                    file_id: Some(&source.file_id),
                    hash: &source.content_hash,
                    sha256: None,
                    origin: TypeScriptProgramOrigin::Project,
                },
            )?;
        }
        for library in &request.libraries {
            inventory.insert(
                format!("{TOOL_ROOT}/{}", library.path),
                Input {
                    text: &library.text,
                    file_id: None,
                    hash: &library.content_hash,
                    sha256: None,
                    origin: TypeScriptProgramOrigin::CompilerLibrary,
                },
            )?;
        }
        if let Some(package) =
            package_context::Context::new(request, &inventory, captured_sources, cancellation)?
        {
            package.insert(&mut inventory)?;
            inventory.package = Some(package);
        }
        Ok(inventory)
    }

    fn insert(&mut self, path: String, input: Input<'a>) -> Result<(), TypeScriptProgramError> {
        let mut parent = path.as_str();
        while let Some((directory, _)) = parent.rsplit_once('/') {
            if directory.is_empty() {
                break;
            }
            self.directories.insert(directory.to_owned());
            parent = directory;
        }
        if self.files.insert(path, input).is_some() {
            return Err(TypeScriptProgramError::Identity);
        }
        Ok(())
    }
}

pub(super) fn request(
    request: &TypeScriptProgramRequest,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    request_fields(request, cancellation, true)
}

pub(super) fn template(
    request: &TypeScriptProgramRequest,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if !request.sources.is_empty() {
        return Err(TypeScriptProgramError::Identity);
    }
    request_fields(request, cancellation, false)
}

fn request_fields(
    request: &TypeScriptProgramRequest,
    cancellation: &Cancellation,
    captured_sources: bool,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if request.schema != TYPESCRIPT_PROGRAM_REQUEST_SCHEMA
        || request.compiler.version != TYPESCRIPT_PROGRAM_COMPILER_VERSION
    {
        return Err(TypeScriptProgramError::Schema);
    }
    label(&request.request_id)?;
    if request.compiler.bundle_digest.len() != 64
        || !request
            .compiler
            .bundle_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    let limits = request.limits;
    if limits.max_lookups == 0
        || limits.max_lookups
            > match request.lookup_encoding {
                None => rootlight_ir::MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS,
                Some(TypeScriptProgramLookupEncoding::Interned) => {
                    rootlight_ir::MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS
                }
            }
        || limits.max_output_bytes == 0
        || limits.max_output_bytes > TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES
        || limits.max_program_files == 0
        || limits.max_program_files > MAX_PROGRAM_FILES
        || limits.max_programs == 0
        || limits.max_programs > MAX_PROGRAMS
        || request.profiles.is_empty()
        || request.profiles.len() > limits.max_programs
        || request.sources.len() > MAX_SOURCE_FILES
        || request.libraries.len() > MAX_LIBRARIES
    {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut bytes = 0_usize;
    let mut paths = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for source in &request.sources {
        cancellation.check()?;
        relative(&source.path)?;
        label(&source.file_id)?;
        label(&source.content_hash)?;
        if !paths.insert(source.path.as_str()) || !identities.insert(source.file_id.as_str()) {
            return Err(TypeScriptProgramError::Identity);
        }
        source_text(&source.text, &mut bytes)?;
    }
    let mut libraries = BTreeSet::new();
    for library in &request.libraries {
        cancellation.check()?;
        relative(&library.path)?;
        if !library.path.starts_with("lib/")
            || !library.path.ends_with(".d.ts")
            || !libraries.insert(library.path.as_str())
        {
            return Err(TypeScriptProgramError::Path);
        }
        label(&library.content_hash)?;
        source_text(&library.text, &mut bytes)?;
    }
    let mut profiles = BTreeSet::new();
    for profile in &request.profiles {
        cancellation.check()?;
        label(&profile.id)?;
        relative(&profile.config_path)?;
        if !profile.config_path.ends_with(".json")
            || (captured_sources && !paths.contains(profile.config_path.as_str()))
            || !profiles.insert(profile.id.as_str())
        {
            return Err(TypeScriptProgramError::Identity);
        }
        options(&profile.options_overrides, cancellation)?;
    }
    if request.package_context.is_some() {
        Inventory::new(request, captured_sources, cancellation)?;
    }
    Ok(())
}

fn source_text(text: &str, total: &mut usize) -> Result<(), TypeScriptProgramError> {
    if text.len() > 1024 * 1024 {
        return Err(TypeScriptProgramError::Limit);
    }
    *total = total
        .checked_add(text.len())
        .ok_or(TypeScriptProgramError::Limit)?;
    if *total > TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    Ok(())
}

fn label(value: &str) -> Result<(), TypeScriptProgramError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    Ok(())
}

fn relative(path: &str) -> Result<(), TypeScriptProgramError> {
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(TypeScriptProgramError::Path);
    }
    Ok(())
}

fn absolute(path: &str) -> Result<(), TypeScriptProgramError> {
    if path == "/" {
        return Ok(());
    }
    relative(path.strip_prefix('/').ok_or(TypeScriptProgramError::Path)?)
}

fn lookup_path(lookup: &TypeScriptProgramLookup) -> Result<(), TypeScriptProgramError> {
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;
    // The compiler probes virtual node:-module candidates that cannot name captured files.
    // Only negative occupancy probes may retain these spellings; ordinary paths stay strict.
    if matches!(
        lookup.operation,
        Operation::FileExists | Operation::DirectoryExists
    ) && lookup.outcome == Outcome::KnownAbsent
        && rootlight_ir::is_typescript_negative_virtual_lookup_path(&lookup.path)
    {
        return Ok(());
    }
    absolute(&lookup.path)
}

fn options(
    options: &Map<String, Value>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut size = 0_usize;
    for (key, value) in options {
        cancellation.check()?;
        size = size
            .checked_add(key.len())
            .ok_or(TypeScriptProgramError::Limit)?;
        json_value(value, 1, &mut size, cancellation)?;
    }
    if size > MAX_OPTIONS_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    Ok(())
}

fn json_value(
    value: &Value,
    depth: usize,
    size: &mut usize,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if depth > MAX_OPTIONS_DEPTH || *size > MAX_OPTIONS_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    *size = size.checked_add(8).ok_or(TypeScriptProgramError::Limit)?;
    match value {
        Value::String(text) => {
            *size = size
                .checked_add(text.len())
                .ok_or(TypeScriptProgramError::Limit)?;
        }
        Value::Array(values) => {
            for value in values {
                json_value(value, depth + 1, size, cancellation)?;
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                *size = size
                    .checked_add(key.len())
                    .ok_or(TypeScriptProgramError::Limit)?;
                json_value(value, depth + 1, size, cancellation)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    if *size > MAX_OPTIONS_BYTES {
        return Err(TypeScriptProgramError::Limit);
    }
    Ok(())
}

pub(super) fn decode_interned(
    request: &TypeScriptProgramRequest,
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<TypeScriptProgramResult, TypeScriptProgramError> {
    use rootlight_ir::{TypeScriptProgramInternedLookups, TypeScriptProgramLookupTraceError};

    let wire: super::wire::InternedTypeScriptProgramResult =
        serde_json::from_slice(bytes).map_err(TypeScriptProgramError::Json)?;
    if request.lookup_encoding != Some(wire.lookup_encoding) {
        return Err(TypeScriptProgramError::Identity);
    }
    let trace = match TypeScriptProgramInternedLookups::new(
        wire.lookup_rows,
        wire.lookups,
        request.limits.max_lookups,
        || cancellation.check().is_err(),
    ) {
        Ok(trace) => trace,
        Err(TypeScriptProgramLookupTraceError::Shape) => {
            return Err(TypeScriptProgramError::Lookup);
        }
        Err(TypeScriptProgramLookupTraceError::Limit) => {
            return Err(TypeScriptProgramError::Limit);
        }
        Err(TypeScriptProgramLookupTraceError::Cancelled) => {
            cancellation.check()?;
            return Err(TypeScriptProgramError::Lookup);
        }
    };
    // The public result keeps literal rows; its caller admits this bounded expansion.
    let mut lookups = Vec::new();
    lookups
        .try_reserve_exact(trace.len())
        .map_err(|_| TypeScriptProgramError::Limit)?;
    for row in trace.iter() {
        cancellation.check()?;
        lookups.push(row.clone());
    }
    Ok(TypeScriptProgramResult {
        schema: wire.schema,
        request_id: wire.request_id,
        compiler_version: wire.compiler_version,
        bundle_digest: wire.bundle_digest,
        programs: wire.programs,
        lookups,
        package_context: wire.package_context,
        scope: wire.scope,
    })
}

pub(super) fn result(
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if result.schema != TYPESCRIPT_PROGRAM_RESULT_SCHEMA || result.scope != "compiler_program_only"
    {
        return Err(TypeScriptProgramError::Schema);
    }
    if result.request_id != request.request_id
        || result.compiler_version != request.compiler.version
        || result.bundle_digest != request.compiler.bundle_digest
        || result.programs.len() != request.profiles.len()
    {
        return Err(TypeScriptProgramError::Identity);
    }
    if result.lookups.len() > request.limits.max_lookups {
        return Err(TypeScriptProgramError::Limit);
    }
    direct_imported_class::check_count(&result.programs)?;
    explicit_interface_reexports::check_count(&result.programs)?;
    project_type_references::validate_agreement(&result.programs, cancellation)?;
    star_reexports::validate_agreement(&result.programs, cancellation)?;
    augmented_reexports::validate_agreement(&result.programs, cancellation)?;
    let mut default_function_work = default_function::Work::new(&result.programs)?;
    let mut direct_function_work = direct_imported_function::Work::new(&result.programs)?;
    let inventory = Inventory::new(request, true, cancellation)?;
    if result.package_context.as_ref()
        != inventory.package.as_ref().map(|package| &package.inventory)
    {
        return Err(TypeScriptProgramError::Identity);
    }
    for lookup in &result.lookups {
        cancellation.check()?;
        validate_lookup(lookup, &inventory)?;
    }
    let profiles = request
        .profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile))
        .collect::<BTreeMap<_, _>>();
    let mut seen = BTreeSet::new();
    let mut next_lookup = 0_usize;
    let mut imports = 0_usize;
    let mut named_bindings = 0_usize;
    let mut named_type_bindings = 0_usize;
    for program in &result.programs {
        cancellation.check()?;
        let profile = profiles
            .get(program.id.as_str())
            .ok_or(TypeScriptProgramError::Identity)?;
        if !seen.insert(program.id.as_str()) || program.config_path != profile.config_path {
            return Err(TypeScriptProgramError::Identity);
        }
        if program.lookup_start != next_lookup
            || program.lookup_end < program.lookup_start
            || program.lookup_end > result.lookups.len()
        {
            return Err(TypeScriptProgramError::Lookup);
        }
        next_lookup = program.lookup_end;
        options(&program.effective_options, cancellation)?;
        named_bindings = named_bindings
            .checked_add(program.aliased_import_bindings.as_ref().map_or(0, Vec::len))
            .and_then(|count| {
                count.checked_add(
                    program
                        .unaliased_augmented_import_bindings
                        .as_ref()
                        .map_or(0, Vec::len),
                )
            })
            .ok_or(TypeScriptProgramError::Limit)?;
        if named_bindings > aliased_imports::MAX_BINDINGS {
            return Err(TypeScriptProgramError::Limit);
        }
        named_type_bindings = named_type_bindings
            .checked_add(
                program
                    .export_equals_named_type_bindings
                    .as_ref()
                    .map_or(0, Vec::len),
            )
            .filter(|count| *count <= export_equals_named_types::MAX_BINDINGS)
            .ok_or(TypeScriptProgramError::Limit)?;
        validate_program(
            request,
            program,
            &inventory,
            &result.lookups,
            &mut default_function_work,
            &mut direct_function_work,
            cancellation,
        )?;
        imports = imports
            .checked_add(program.imports.len())
            .ok_or(TypeScriptProgramError::Limit)?;
        if imports > MAX_IMPORTS {
            return Err(TypeScriptProgramError::Limit);
        }
    }
    if next_lookup != result.lookups.len() {
        return Err(TypeScriptProgramError::Lookup);
    }
    direct_imported_class::validate_agreement(&result.programs, cancellation)?;
    default_function::validate_agreement(&result.programs, cancellation)?;
    direct_imported_function::validate_agreement(&result.programs, cancellation)?;
    explicit_interface_reexports::validate_agreement(&result.programs, cancellation)
}

fn validate_program(
    request: &TypeScriptProgramRequest,
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    lookups: &[TypeScriptProgramLookup],
    default_function_work: &mut default_function::Work,
    direct_function_work: &mut direct_imported_function::Work,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if program.source_files.len() > request.limits.max_program_files
        || program.root_files.len() > request.limits.max_program_files
    {
        return Err(TypeScriptProgramError::Limit);
    }
    if let Some(end) = program.configuration_lookup_end
        && !(program.lookup_start..=program.lookup_end).contains(&end)
    {
        return Err(TypeScriptProgramError::Lookup);
    }
    let mut members = BTreeSet::new();
    for member in &program.source_files {
        cancellation.check()?;
        let input = inventory
            .files
            .get(&member.path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if !members.insert(member.path.as_str())
            || member.origin != input.origin
            || member.file_id.as_deref() != input.file_id
            || member.content_hash != input.hash
            || member.sha256.as_deref() != input.sha256
        {
            return Err(TypeScriptProgramError::Identity);
        }
    }
    let mut roots = BTreeSet::new();
    for path in &program.root_files {
        absolute(path)?;
        if !path.starts_with(PROJECT_PREFIX) || !roots.insert(path.as_str()) {
            return Err(TypeScriptProgramError::Identity);
        }
        // Missing explicit roots remain part of the selected program. Erasing
        // them would turn a compiler diagnostic into a different program.
        if !members.contains(path.as_str()) {
            let failed_lookup = lookups
                .get(program.lookup_start..program.lookup_end)
                .ok_or(TypeScriptProgramError::Lookup)?
                .iter()
                .any(|lookup| {
                    lookup.path == *path
                        && matches!(
                            lookup.operation,
                            TypeScriptProgramLookupOperation::ReadFile
                                | TypeScriptProgramLookupOperation::FileExists
                        )
                        && matches!(
                            lookup.outcome,
                            TypeScriptProgramLookupOutcome::KnownAbsent
                                | TypeScriptProgramLookupOutcome::NotAdmitted
                        )
                });
            if !failed_lookup
                || !program
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.category == "error")
            {
                return Err(TypeScriptProgramError::Identity);
            }
        }
    }
    let mut sites = BTreeSet::new();
    let mut traces = BTreeMap::new();
    let mut explicit = explicit_interface_reexports::SelectedImports::new(program, cancellation)?;
    for import in &program.imports {
        cancellation.check()?;
        if import.side_effect_only == Some(true) && import.compiler_import != Some(true) {
            return Err(TypeScriptProgramError::Source);
        }
        if import.lookup_start < program.lookup_start
            || program
                .configuration_lookup_end
                .is_some_and(|end| import.lookup_start < end)
            || import.lookup_end < import.lookup_start
            || import.lookup_end > program.lookup_end
        {
            return Err(TypeScriptProgramError::Lookup);
        }
        if import.lookup_start != import.lookup_end {
            let witness = (&import.importer, &import.literal, &import.target);
            if let Some(previous) = traces.insert((import.lookup_start, import.lookup_end), witness)
                && previous != witness
            {
                return Err(TypeScriptProgramError::Lookup);
            }
        }
        if !members.contains(import.importer.as_str())
            || !sites.insert((
                &import.importer,
                import.statement_start,
                import.statement_end,
                import.literal_start,
                import.literal_end,
            ))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&import.importer)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project {
            return Err(TypeScriptProgramError::Source);
        }
        validate_import(import, source.text, cancellation)?;
        if let Some(target) = &import.target
            && !members.contains(target.as_str())
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let mut declarations = BTreeSet::new();
        for file in &import.symbol_declaration_files {
            if !members.contains(file.as_str()) || !declarations.insert(file.as_str()) {
                return Err(TypeScriptProgramError::Identity);
            }
        }
        if let Some(selected) = &mut explicit {
            selected.observe(import);
        }
    }
    if let Some(selected) = explicit {
        selected.validate(program, inventory, &members, lookups, cancellation)?;
    }
    star_reexports::validate(program, inventory, &members, lookups, cancellation)?;
    augmented_reexports::validate(program, inventory, &members, lookups, cancellation)?;
    if let Some(keys) = &program.imported_keys {
        validate_imported_keys(keys, program, inventory, &members, cancellation)?;
    }
    aliased_imports::validate(program, inventory, &members, lookups, cancellation)?;
    if let Some(bindings) = &program.property_bindings {
        validate_property_bindings(
            bindings,
            false,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(bindings) = &program.member_bindings {
        validate_property_bindings(
            bindings,
            true,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(bindings) = &program.umd_type_bindings {
        validate_umd_type_bindings(
            bindings,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(bindings) = &program.export_equals_bindings {
        validate_export_equals_bindings(
            bindings,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    export_equals_named_types::validate(program, inventory, &members, lookups, cancellation)?;
    if let Some(bindings) = &program.umd_constructor_alias_bindings {
        validate_umd_constructor_alias_bindings(
            bindings,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(bindings) = &program.package_global_calls {
        validate_package_global_calls(
            bindings,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(witnesses) = &program.vue_template_witnesses {
        vue_template::validate_witnesses(
            witnesses,
            program,
            inventory,
            &members,
            lookups,
            cancellation,
        )?;
    }
    if let Some(bindings) = &program.jsx_bindings {
        validate_jsx_bindings(bindings, program, inventory, &members, cancellation)?;
    }
    let mut validated_libraries = BTreeSet::new();
    if let Some(keys) = &program.library_keys {
        validate_library_keys(
            keys,
            inventory,
            &members,
            &mut validated_libraries,
            cancellation,
        )?;
    }
    if let Some(keys) = &program.local_keys {
        validate_local_keys(
            keys,
            inventory,
            &members,
            &mut validated_libraries,
            cancellation,
        )?;
    }
    // The serialized packet ceiling bounds diagnostic cardinality. Keeping all
    // compiler errors is part of capture, not a claim that the program is clean.
    validate_diagnostics(&program.diagnostics, cancellation)?;
    if let Some(diagnostics) = &program.configuration_diagnostics {
        validate_diagnostics(diagnostics, cancellation)?;
    }
    project_type_references::validate(program, inventory, &members, lookups, cancellation)?;
    direct_imported_class::validate_program(program, inventory, &members, lookups, cancellation)?;
    default_function::validate_program(
        program,
        inventory,
        &members,
        lookups,
        default_function_work,
        cancellation,
    )?;
    direct_imported_function::validate_program(
        program,
        inventory,
        &members,
        lookups,
        direct_function_work,
        cancellation,
    )
}

fn source_range(range: TypeScriptProgramRange, text: &str) -> Result<&str, TypeScriptProgramError> {
    if range.start >= range.end {
        return Err(TypeScriptProgramError::Source);
    }
    text.get(range.start..range.end)
        .ok_or(TypeScriptProgramError::Source)
}

fn contains_range(outer: TypeScriptProgramRange, inner: TypeScriptProgramRange) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn validate_imported_keys(
    keys: &[TypeScriptProgramImportedKey],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if keys.len() > MAX_IMPORTS {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut imports = BTreeMap::new();
    for import in &program.imports {
        cancellation.check()?;
        imports
            .entry((
                import.importer.as_str(),
                import.statement_start,
                import.statement_end,
            ))
            .and_modify(|entry| *entry = None)
            .or_insert(Some(import));
    }
    let mut sites = BTreeSet::new();
    let mut uses = BTreeSet::new();
    for key in keys {
        cancellation.check()?;
        if !members.contains(key.importer.as_str())
            || !members.contains(key.target.path.as_str())
            || key.importer == key.target.path
            || !sites.insert((key.importer.as_str(), key.property.start, key.property.end))
            || !uses.insert((key.importer.as_str(), key.key_use.start, key.key_use.end))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&key.importer)
            .ok_or(TypeScriptProgramError::Identity)?;
        let target = inventory
            .files
            .get(&key.target.path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || target.origin != TypeScriptProgramOrigin::Project
        {
            return Err(TypeScriptProgramError::Source);
        }
        for range in [
            key.property,
            key.bracketed_name,
            key.key_use,
            key.import_statement,
            key.import_specifier,
            key.import_local_name,
            key.imported_name_span,
        ] {
            source_range(range, source.text)?;
        }
        for range in [
            key.target.declaration,
            key.target.name,
            key.target.annotation,
        ] {
            source_range(range, target.text)?;
        }
        let valid_name = |name: &str| {
            !name.is_empty()
                && name.len() <= 256
                && !name.contains(['\0', '\\'])
                && rootlight_adapter_sdk::canonical_ecmascript_identifier(name, 256)
                    .is_some_and(|canonical| canonical == name)
        };
        if !valid_name(&key.local_name)
            || !valid_name(&key.imported_name)
            || source_range(key.key_use, source.text)? != key.local_name
            || source_range(key.import_local_name, source.text)? != key.local_name
            || source_range(key.imported_name_span, source.text)? != key.imported_name
            || source_range(key.target.name, target.text)? != key.imported_name
            || source_range(key.target.annotation, target.text)? != "unique symbol"
            || !contains_range(key.property, key.bracketed_name)
            || key.bracketed_name == key.property
            || !contains_range(key.bracketed_name, key.key_use)
            || key.key_use.start <= key.bracketed_name.start
            || key.key_use.end >= key.bracketed_name.end
            || !source_range(key.bracketed_name, source.text)?.starts_with('[')
            || !source_range(key.bracketed_name, source.text)?.ends_with(']')
            || !contains_range(key.import_statement, key.import_specifier)
            || key.import_statement == key.import_specifier
            || !contains_range(key.import_specifier, key.import_local_name)
            || !contains_range(key.import_specifier, key.imported_name_span)
            || !contains_range(key.target.declaration, key.target.name)
            || !contains_range(key.target.declaration, key.target.annotation)
            || key.target.name.end >= key.target.annotation.start
        {
            return Err(TypeScriptProgramError::Source);
        }
        let import = imports
            .get(&(
                key.importer.as_str(),
                key.import_statement.start,
                key.import_statement.end,
            ))
            .copied()
            .flatten()
            .ok_or(TypeScriptProgramError::Source)?;
        if import.compiler_import != Some(true)
            || import.literal != key.module
            || import.target.as_deref() != Some(key.target.path.as_str())
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

fn validate_library_keys(
    keys: &[TypeScriptProgramLibraryKey],
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    validated_libraries: &mut BTreeSet<String>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if keys.len() > MAX_LIBRARY_KEYS {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut properties = BTreeSet::new();
    let mut names = BTreeSet::new();
    for key in keys {
        cancellation.check()?;
        if !members.contains(key.source.as_str())
            || !properties.insert((key.source.as_str(), key.property.start, key.property.end))
            || !names.insert((
                key.source.as_str(),
                key.bracketed_name.start,
                key.bracketed_name.end,
            ))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&key.source)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project {
            return Err(TypeScriptProgramError::Source);
        }
        let property = source_range(key.property, source.text)?;
        let bracketed = source_range(key.bracketed_name, source.text)?;
        let receiver = source_range(key.receiver, source.text)?;
        let member = source_range(key.member, source.text)?;
        if key.name.is_empty()
            || key.name.len() > 256
            || !key.name.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphabetic()
                    || byte == b'_'
                    || byte == b'$'
                    || (index > 0 && byte.is_ascii_digit())
            })
            || member != key.name
            || receiver != "Symbol"
            || !property.starts_with('[')
            || !bracketed.starts_with('[')
            || !bracketed.ends_with(']')
            || key.property.start != key.bracketed_name.start
            || !contains_range(key.property, key.bracketed_name)
            || key.bracketed_name.end >= key.property.end
            || !contains_range(key.bracketed_name, key.receiver)
            || !contains_range(key.bracketed_name, key.member)
            || key.receiver.start <= key.bracketed_name.start
            || key.receiver.end >= key.member.start
            || key.member.end >= key.bracketed_name.end
        {
            return Err(TypeScriptProgramError::Source);
        }
        for (target, expected_name, expected_annotation) in [
            (&key.receiver_target, "Symbol", "SymbolConstructor"),
            (&key.target, key.name.as_str(), "unique symbol"),
        ] {
            validate_library_target(
                target,
                (expected_name, expected_annotation),
                inventory,
                members,
                validated_libraries,
                cancellation,
            )?;
        }
    }
    Ok(())
}

fn validate_library_target(
    target: &TypeScriptProgramLibraryKeyTarget,
    spelling: (&str, &str),
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    validated: &mut BTreeSet<String>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    cancellation.check()?;
    if !members.contains(target.path.as_str()) {
        return Err(TypeScriptProgramError::Identity);
    }
    let input = inventory
        .files
        .get(&target.path)
        .ok_or(TypeScriptProgramError::Identity)?;
    if input.origin != TypeScriptProgramOrigin::CompilerLibrary {
        return Err(TypeScriptProgramError::Source);
    }
    if !validated.contains(&target.path) {
        if rootlight_ids::content_hash(input.text.as_bytes()).to_string() != input.hash {
            return Err(TypeScriptProgramError::Identity);
        }
        validated.insert(target.path.clone());
    }
    source_range(target.declaration, input.text)?;
    if source_range(target.name, input.text)? != spelling.0
        || source_range(target.annotation, input.text)? != spelling.1
        || !contains_range(target.declaration, target.name)
        || !contains_range(target.declaration, target.annotation)
        || target.name.end >= target.annotation.start
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn validate_local_keys(
    keys: &[TypeScriptProgramLocalKey],
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    validated_libraries: &mut BTreeSet<String>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if keys.len() > MAX_LOCAL_KEYS {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut properties = BTreeSet::new();
    let mut uses = BTreeSet::new();
    for key in keys {
        cancellation.check()?;
        if !members.contains(key.source.as_str())
            || !properties.insert((key.source.as_str(), key.property.start, key.property.end))
            || !uses.insert((key.source.as_str(), key.key_use.start, key.key_use.end))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&key.source)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project {
            return Err(TypeScriptProgramError::Source);
        }
        for range in [
            key.property,
            key.bracketed_name,
            key.key_use,
            key.declaration,
            key.declaration_name,
            key.initializer,
            key.callee,
        ] {
            source_range(range, source.text)?;
        }
        let bracket = source_range(key.bracketed_name, source.text)?;
        if key.name.is_empty()
            || key.name.len() > 256
            || key.name.contains('\\')
            || key.name.chars().any(char::is_control)
            || !rootlight_adapter_sdk::canonical_ecmascript_identifier(&key.name, 256)
                .is_some_and(|canonical| canonical == key.name)
            || source_range(key.key_use, source.text)? != key.name
            || source_range(key.declaration_name, source.text)? != key.name
            || source_range(key.callee, source.text)? != "Symbol"
            || !bracket.starts_with('[')
            || !bracket.ends_with(']')
            || key.property.start != key.bracketed_name.start
            || !contains_range(key.property, key.bracketed_name)
            || key.bracketed_name.end >= key.property.end
            || !contains_range(key.bracketed_name, key.key_use)
            || key.key_use.start <= key.bracketed_name.start
            || key.key_use.end >= key.bracketed_name.end
            || !contains_range(key.declaration, key.declaration_name)
            || !contains_range(key.declaration, key.initializer)
            || key.declaration.start != key.declaration_name.start
            || key.declaration.end != key.initializer.end
            || key.declaration_name.end >= key.initializer.start
            || !contains_range(key.initializer, key.callee)
            || key.initializer.start != key.callee.start
            || key.callee.end >= key.initializer.end
            || !source_range(key.initializer, source.text)?.ends_with(')')
        {
            return Err(TypeScriptProgramError::Source);
        }
        validate_library_target(
            &key.receiver_target,
            ("Symbol", "SymbolConstructor"),
            inventory,
            members,
            validated_libraries,
            cancellation,
        )?;
    }
    Ok(())
}

fn validate_jsx_bindings(
    bindings: &[TypeScriptProgramJsxBinding],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.len() > MAX_JSX_BINDINGS {
        return Err(TypeScriptProgramError::Limit);
    }
    if !bindings.is_empty()
        && (program
            .effective_options
            .get("jsx")
            .is_some_and(|value| value.as_u64() != Some(1))
            || program
                .effective_options
                .get("noEmit")
                .and_then(Value::as_bool)
                != Some(true))
    {
        return Err(TypeScriptProgramError::Identity);
    }
    let mut elements = BTreeSet::new();
    let mut tags = BTreeSet::new();
    for binding in bindings {
        cancellation.check()?;
        if !members.contains(binding.source.as_str())
            || !members.contains(binding.target.path.as_str())
            || !elements.insert((
                binding.source.as_str(),
                binding.element.start,
                binding.element.end,
            ))
            || !tags.insert((binding.source.as_str(), binding.tag.start, binding.tag.end))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&binding.source)
            .ok_or(TypeScriptProgramError::Identity)?;
        let target = inventory
            .files
            .get(&binding.target.path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || target.origin != TypeScriptProgramOrigin::Project
        {
            return Err(TypeScriptProgramError::Source);
        }
        let element = source_range(binding.element, source.text)?;
        let tag = source_range(binding.tag, source.text)?;
        source_range(binding.target.declaration, target.text)?;
        let declaration_name = source_range(binding.target.name, target.text)?;
        if binding.name.is_empty()
            || binding.name.len() > 256
            || binding.name.contains('\\')
            || binding.name.chars().any(char::is_control)
            || !rootlight_adapter_sdk::canonical_ecmascript_identifier(&binding.name, 256)
                .is_some_and(|canonical| canonical == binding.name.as_str())
            || tag != binding.name
            || declaration_name != binding.name
            || !contains_range(binding.element, binding.tag)
            || binding.element == binding.tag
            || !contains_range(binding.target.declaration, binding.target.name)
            || binding.target.declaration == binding.target.name
            || !element.ends_with('>')
        {
            return Err(TypeScriptProgramError::Source);
        }
        // A closing tag with the same spelling is not the observed opening NAME.
        let prefix = source
            .text
            .get(binding.element.start..binding.tag.start)
            .ok_or(TypeScriptProgramError::Source)?;
        if !prefix
            .strip_prefix('<')
            .is_some_and(|prefix| prefix.chars().all(char::is_whitespace))
        {
            return Err(TypeScriptProgramError::Source);
        }
        let intrinsic = binding.name.as_bytes()[0].is_ascii_lowercase();
        if match binding.kind {
            TypeScriptProgramJsxKind::Intrinsic => !intrinsic,
            TypeScriptProgramJsxKind::Component => {
                intrinsic || binding.source != binding.target.path
            }
        } {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

fn validate_diagnostics(
    diagnostics: &[TypeScriptProgramDiagnostic],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    for diagnostic in diagnostics {
        cancellation.check()?;
        if diagnostic.message.len() > 8192
            || diagnostic.message.contains('\0')
            || !matches!(
                diagnostic.category.as_str(),
                "warning" | "error" | "suggestion" | "message"
            )
        {
            return Err(TypeScriptProgramError::Limit);
        }
    }
    Ok(())
}

fn validate_import(
    import: &TypeScriptProgramImport,
    text: &str,
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if import.statement_start >= import.statement_end
        || import.literal_start >= import.literal_end
        || import.literal_start < import.statement_start
        || import.literal_end > import.statement_end
        || import.literal.len() > 4096
    {
        return Err(TypeScriptProgramError::Source);
    }
    text.get(import.statement_start..import.statement_end)
        .ok_or(TypeScriptProgramError::Source)?;
    let literal = text
        .get(import.literal_start..import.literal_end)
        .ok_or(TypeScriptProgramError::Source)?;
    let decoded = rootlight_adapter_sdk::decode_ecmascript_string_literal(literal, cancellation)
        .map_err(TypeScriptProgramError::Literal)?;
    if decoded.as_deref() != Some(import.literal.as_str()) {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn validate_lookup(
    lookup: &TypeScriptProgramLookup,
    inventory: &Inventory<'_>,
) -> Result<(), TypeScriptProgramError> {
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;
    lookup_path(lookup)?;
    if let Some(package) = &inventory.package {
        return package.lookup(lookup, inventory);
    }
    if lookup.origin.is_some() || lookup.context_digest.is_some() || lookup.sha256.is_some() {
        return Err(TypeScriptProgramError::Lookup);
    }
    let input = inventory.files.get(&lookup.path);
    let directory = inventory.directories.contains(&lookup.path);
    let in_project = lookup.path == PROJECT_ROOT || lookup.path.starts_with(PROJECT_PREFIX);
    let in_library = lookup.path == TOOL_ROOT
        || lookup.path == LIBRARY_ROOT
        || lookup.path.starts_with(LIBRARY_PREFIX);
    let external_package = lookup.path.split('/').any(|part| part == "node_modules");
    let occupied = match lookup.operation {
        Operation::ReadFile | Operation::FileExists => input.is_some(),
        Operation::DirectoryExists | Operation::GetDirectories | Operation::ReadDirectory => {
            directory
        }
        Operation::Realpath => input.is_some() || directory,
    };
    match lookup.outcome {
        Outcome::Present => match lookup.operation {
            Operation::ReadFile | Operation::FileExists => {
                let input = input.ok_or(TypeScriptProgramError::Lookup)?;
                if lookup.content_hash.as_deref() != Some(input.hash) {
                    return Err(TypeScriptProgramError::Lookup);
                }
            }
            Operation::Realpath => {
                if let Some(input) = input {
                    if lookup.content_hash.as_deref() != Some(input.hash) {
                        return Err(TypeScriptProgramError::Lookup);
                    }
                } else if !directory || lookup.content_hash.is_some() {
                    return Err(TypeScriptProgramError::Lookup);
                }
            }
            Operation::DirectoryExists | Operation::GetDirectories | Operation::ReadDirectory => {
                if !directory || lookup.content_hash.is_some() {
                    return Err(TypeScriptProgramError::Lookup);
                }
            }
        },
        Outcome::KnownAbsent => {
            if occupied
                || lookup.content_hash.is_some()
                || !(in_project || in_library)
                || external_package
            {
                return Err(TypeScriptProgramError::Lookup);
            }
        }
        Outcome::NotAdmitted => {
            if input.is_some() || directory || lookup.content_hash.is_some() {
                return Err(TypeScriptProgramError::Lookup);
            }
        }
    }
    Ok(())
}

pub(super) fn packet(bytes: &[u8], maximum: usize) -> Result<(), TypeScriptProgramError> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(TypeScriptProgramError::Limit);
    }
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_PACKET_DEPTH {
                        return Err(TypeScriptProgramError::Limit);
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: bool,
}

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(length) = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .filter(|length| *length <= TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES)
        else {
            self.limit = true;
            return Err(io::Error::other("typescript input limit"));
        };
        self.bytes
            .try_reserve(length - self.bytes.len())
            .map_err(|_| io::Error::other("typescript input allocation"))?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>, TypeScriptProgramError> {
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        limit: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.bytes),
        Err(_) if writer.limit => Err(TypeScriptProgramError::Limit),
        Err(error) => Err(TypeScriptProgramError::Json(error)),
    }
}

fn validate_property_bindings(
    bindings: &[TypeScriptProgramPropertyBinding],
    members_only: bool,
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let maximum = if members_only { 8192 } else { 4096 };
    if bindings.len() > maximum {
        return Err(TypeScriptProgramError::Limit);
    }
    if bindings.iter().any(|binding| {
        binding.kind.reference_only() != members_only
            || (binding.kind != TypeScriptProgramPropertyKind::MemberDeclaration
                && !binding.alternatives.is_empty())
    }) {
        return Err(TypeScriptProgramError::Identity);
    }
    if bindings.iter().any(|binding| {
        binding.alternatives.len() >= rootlight_ir::MAX_TYPESCRIPT_MEMBER_DECLARATIONS
    }) {
        return Err(TypeScriptProgramError::Limit);
    }
    if !bindings.is_empty()
        && program
            .effective_options
            .get("noEmit")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(TypeScriptProgramError::Identity);
    }
    let class_property_reads = bindings
        .iter()
        .any(|binding| binding.kind != TypeScriptProgramPropertyKind::PropertySignature)
        .then(|| program_source_reads(program, members, lookups, cancellation))
        .transpose()?;
    let mut names = BTreeSet::new();
    for binding in bindings {
        cancellation.check()?;
        let computed = binding.kind == TypeScriptProgramPropertyKind::ComputedMemberDeclaration;
        let assigned = binding.kind.assignment_declaration();
        if !members.contains(binding.source.as_str())
            || !names.insert((
                binding.source.as_str(),
                binding.member.start,
                binding.member.end,
            ))
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&binding.source)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project {
            return Err(TypeScriptProgramError::Source);
        }
        source_range(binding.access, source.text)?;
        let receiver = source_range(binding.receiver, source.text)?;
        let member = source_range(binding.member, source.text)?;
        if binding.name.is_empty()
            || binding.name.len() > 256
            || binding.name.contains('\\')
            || !rootlight_adapter_sdk::canonical_ecmascript_identifier(&binding.name, 256)
                .is_some_and(|canonical| canonical == binding.name.as_str())
            || member != binding.name
            || !contains_range(binding.access, binding.receiver)
            || !contains_range(binding.access, binding.member)
            || binding.receiver.start != binding.access.start
            || binding.member.end != binding.access.end
            || binding.receiver.end >= binding.member.start
            || !source
                .text
                .get(binding.receiver.end..binding.member.start)
                .is_some_and(|separator| {
                    let separator = separator.trim();
                    separator == "." || (members_only && separator == "?.")
                })
        {
            return Err(TypeScriptProgramError::Source);
        }
        if (binding.kind == TypeScriptProgramPropertyKind::ParameterProperty
            && binding.target.declaration.start >= binding.target.name.start)
            || (binding.kind == TypeScriptProgramPropertyKind::PropertyDeclaration
                && (receiver != "this" || binding.source != binding.target.path))
            || (binding.kind == TypeScriptProgramPropertyKind::InstancePropertyDeclaration
                && (matches!(receiver, "this" | "super")
                    || receiver.contains('\\')
                    || !rootlight_adapter_sdk::canonical_ecmascript_identifier(receiver, 256)
                        .is_some_and(|canonical| canonical == receiver)))
        {
            return Err(TypeScriptProgramError::Source);
        }
        let mut declarations = BTreeSet::new();
        let mut export_seen = false;
        for selected in std::iter::once(&binding.target).chain(&binding.alternatives) {
            cancellation.check()?;
            if !members.contains(selected.path.as_str())
                || !declarations.insert((
                    selected.path.as_str(),
                    selected.name.start,
                    selected.name.end,
                ))
            {
                return Err(TypeScriptProgramError::Identity);
            }
            let target = inventory
                .files
                .get(&selected.path)
                .ok_or(TypeScriptProgramError::Identity)?;
            if target.origin != TypeScriptProgramOrigin::Project {
                return Err(TypeScriptProgramError::Source);
            }
            source_range(selected.declaration, target.text)?;
            let target_name = source_range(selected.name, target.text)?;
            let valid_name = if computed {
                target_name
                    .strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'))
                    .is_some_and(|inner| !inner.trim().is_empty())
                    && selected.declaration.start == selected.name.start
            } else {
                target_name == binding.name
            };
            if !valid_name
                || !contains_range(selected.declaration, selected.name)
                || (selected.declaration == selected.name)
                    != (members_only && !computed && !assigned)
                || assigned != selected.assignment_owner.is_some()
                || (binding.kind == TypeScriptProgramPropertyKind::ObjectAssignmentDeclaration
                    && (binding.source != selected.path
                        || binding.member != selected.name
                        || binding.access.start != selected.declaration.start))
            {
                return Err(TypeScriptProgramError::Source);
            }
            if let Some(owner) = selected.assignment_owner {
                let owner = source_range(owner, target.text)?;
                let receiver = target
                    .text
                    .get(selected.declaration.start..selected.name.start)
                    .and_then(|prefix| prefix.trim_end().strip_suffix('.').map(str::trim));
                let equals = target
                    .text
                    .get(selected.name.end..selected.declaration.end)
                    .and_then(|suffix| suffix.trim_start().strip_prefix('='));
                if receiver != Some(owner)
                    || rootlight_adapter_sdk::canonical_ecmascript_identifier(owner, 256)
                        .is_none_or(|canonical| canonical != owner)
                    || !equals
                        .is_some_and(|rhs| !rhs.starts_with(['=', '>']) && !rhs.trim().is_empty())
                {
                    return Err(TypeScriptProgramError::Source);
                }
            }
            if let Some(export) = &selected.export_binding {
                if export_seen
                    || binding.kind != TypeScriptProgramPropertyKind::MemberDeclaration
                    || binding.alternatives.is_empty()
                    || !members.contains(export.path.as_str())
                {
                    return Err(TypeScriptProgramError::Identity);
                }
                export_seen = true;
                let terminal = inventory
                    .files
                    .get(&export.path)
                    .ok_or(TypeScriptProgramError::Identity)?;
                let spelling = source_range(export.name, terminal.text)?;
                if terminal.origin != TypeScriptProgramOrigin::Project
                    || rootlight_adapter_sdk::canonical_ecmascript_identifier(spelling, 256)
                        .is_none_or(|value| value != spelling)
                {
                    return Err(TypeScriptProgramError::Source);
                }
                if !class_property_reads
                    .as_ref()
                    .is_some_and(|reads| reads.contains(export.path.as_str()))
                {
                    return Err(TypeScriptProgramError::Lookup);
                }
            }
            if binding.kind != TypeScriptProgramPropertyKind::PropertySignature
                && !class_property_reads.as_ref().is_some_and(|reads| {
                    reads.contains(binding.source.as_str())
                        && reads.contains(selected.path.as_str())
                })
            {
                return Err(TypeScriptProgramError::Lookup);
            }
        }
    }
    Ok(())
}

fn validate_umd_type_bindings(
    bindings: &[TypeScriptProgramUmdTypeBinding],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.len() > MAX_UMD_TYPE_BINDINGS {
        return Err(TypeScriptProgramError::Limit);
    }
    if bindings.is_empty() {
        return Ok(());
    }
    let program_reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut sites = BTreeMap::new();
    for binding in bindings {
        cancellation.check()?;
        if !members.contains(binding.source.as_str())
            || !members.contains(binding.target.path.as_str())
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(&binding.source)
            .ok_or(TypeScriptProgramError::Identity)?;
        let provider = inventory
            .files
            .get(&binding.target.path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || provider.origin != TypeScriptProgramOrigin::Project
            || ![".d.ts", ".d.mts", ".d.cts"]
                .into_iter()
                .any(|extension| binding.target.path.ends_with(extension))
        {
            return Err(TypeScriptProgramError::Source);
        }
        // The lookup and member passes have already authenticated these hashes
        // and identities. Occupancy alone cannot witness either decoded body.
        if !program_reads.contains(binding.source.as_str())
            || !program_reads.contains(binding.target.path.as_str())
        {
            return Err(TypeScriptProgramError::Lookup);
        }

        source_range(binding.qualified, source.text)?;
        let qualifier = umd_identifier(binding.qualifier, source.text)?;
        let member = umd_identifier(binding.member, source.text)?;
        if qualifier != umd_declaration_name(binding.global_alias, provider.text)?
            || member != binding.name
            || member
                != umd_declaration_name(
                    TypeScriptProgramUmdTypeDeclaration {
                        declaration: binding.target.declaration,
                        name: binding.target.name,
                    },
                    provider.text,
                )?
            || umd_declaration_name(binding.namespace, provider.text)?
                != umd_declaration_name(binding.export_assignment, provider.text)?
            || binding.qualified.start != binding.qualifier.start
            || binding.qualified.end != binding.member.end
            || binding.qualifier.end >= binding.member.start
            || !contains_range(binding.namespace.declaration, binding.target.declaration)
            || binding.namespace.name.end >= binding.target.declaration.start
            || binding.target.declaration.end >= binding.namespace.declaration.end
            || !disjoint_ranges(
                binding.namespace.declaration,
                binding.export_assignment.declaration,
            )
            || !disjoint_ranges(
                binding.namespace.declaration,
                binding.global_alias.declaration,
            )
            || !disjoint_ranges(
                binding.export_assignment.declaration,
                binding.global_alias.declaration,
            )
        {
            return Err(TypeScriptProgramError::Source);
        }
        // A simple qualified name cannot contain another such site. The driver
        // emits each file's sites in source order, bounding total trivia work.
        if sites
            .insert(binding.source.as_str(), binding.qualified.end)
            .is_some_and(|previous_end| previous_end > binding.qualified.start)
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let separator = source
            .text
            .get(binding.qualifier.end..binding.member.start)
            .ok_or(TypeScriptProgramError::Source)?;
        let after_dot = umd_trivia(separator, cancellation)?
            .strip_prefix('.')
            .ok_or(TypeScriptProgramError::Source)?;
        if !umd_trivia(after_dot, cancellation)?.is_empty() {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

fn validate_export_equals_bindings(
    bindings: &[TypeScriptProgramExportEqualsBinding],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.len() > MAX_EXPORT_EQUALS_BINDINGS {
        return Err(TypeScriptProgramError::Limit);
    }
    if bindings.is_empty() {
        return Ok(());
    }
    let program_reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut sites = BTreeSet::new();
    for binding in bindings {
        cancellation.check()?;
        let path = binding.source.as_str();
        if !members.contains(path) || !sites.insert(path) {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(path)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || ![".d.ts", ".d.mts", ".d.cts"]
                .into_iter()
                .any(|extension| path.ends_with(extension))
        {
            return Err(TypeScriptProgramError::Source);
        }
        if !program_reads.contains(path) {
            return Err(TypeScriptProgramError::Lookup);
        }
        let statement = binding.statement;
        let operand = binding.operand;
        let class = binding.target;
        let namespace = binding.namespace;
        let text = source.text;
        source_range(statement, text)?;
        if !contains_range(statement, operand)
            || statement.start >= operand.start
            || umd_identifier(operand, text)? != binding.name
            || umd_declaration_name(class, text)? != binding.name
            || umd_declaration_name(namespace, text)? != binding.name
            || !disjoint_ranges(statement, class.declaration)
            || !disjoint_ranges(statement, namespace.declaration)
            || !disjoint_ranges(class.declaration, namespace.declaration)
        {
            return Err(TypeScriptProgramError::Source);
        }
        let prefix = text
            .get(statement.start..operand.start)
            .ok_or(TypeScriptProgramError::Source)?;
        let after_export = prefix
            .strip_prefix("export")
            .ok_or(TypeScriptProgramError::Source)?;
        let after_equals = umd_trivia(after_export, cancellation)?
            .strip_prefix('=')
            .ok_or(TypeScriptProgramError::Source)?;
        let suffix = text
            .get(operand.end..statement.end)
            .ok_or(TypeScriptProgramError::Source)?;
        let suffix_valid = if suffix.is_empty() {
            match umd_trivia(&text[operand.end..], cancellation) {
                Ok(next) => !next.starts_with(';'),
                // A line comment can end at EOF outside the statement node.
                Err(TypeScriptProgramError::Source) => true,
                Err(error) => return Err(error),
            }
        } else {
            umd_trivia(suffix, cancellation)? == ";"
        };
        if !umd_trivia(after_equals, cancellation)?.is_empty() || !suffix_valid {
            return Err(TypeScriptProgramError::Source);
        }
        validate_export_equals_declaration(class, text, &["class"], cancellation)?;
        validate_export_equals_declaration(
            namespace,
            text,
            &["namespace", "module"],
            cancellation,
        )?;
    }
    Ok(())
}

fn validate_package_global_calls(
    bindings: &[TypeScriptProgramPackageGlobalCall],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.len() > MAX_PACKAGE_GLOBAL_CALLS {
        return Err(TypeScriptProgramError::Limit);
    }
    if bindings.is_empty() {
        return Ok(());
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let mut previous: Option<(&str, usize)> = None;
    for binding in bindings {
        cancellation.check()?;
        let (site, target_path) = (binding.source.as_str(), binding.target.path.as_str());
        // Calls may nest, but each native callee belongs to one ordered site.
        if !members.contains(site)
            || !members.contains(target_path)
            || previous.is_some_and(|(path, end)| {
                if path == site {
                    end > binding.callee.start
                } else {
                    package_context::js_compare(path, site).is_gt()
                }
            })
        {
            return Err(TypeScriptProgramError::Identity);
        }
        previous = Some((site, binding.callee.end));
        let source = inventory
            .files
            .get(site)
            .ok_or(TypeScriptProgramError::Identity)?;
        let target = inventory
            .package
            .as_ref()
            .and_then(|package| package.declaration_text(target_path))
            .ok_or(TypeScriptProgramError::Source)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || ![".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]
                .iter()
                .any(|suffix| site.ends_with(suffix))
            || [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|suffix| site.ends_with(suffix))
        {
            return Err(TypeScriptProgramError::Source);
        }
        if !reads.contains(site) || !reads.contains(target_path) {
            return Err(TypeScriptProgramError::Lookup);
        }
        let (call, callee) = (binding.call, binding.callee);
        let (declaration, name) = (binding.target.declaration, binding.target.name);
        let written_call = source_range(call, source.text)?;
        let written_callee = source_range(callee, source.text)?;
        let written_declaration = source_range(declaration, target)?;
        if call.start != callee.start
            || callee.end >= call.end
            || declaration.start != name.start
            || name.end >= declaration.end
            || written_callee != binding.name
            || source_range(name, target)? != written_callee
            || written_callee.len() > 256
            || written_callee.contains('\\')
            || !rootlight_adapter_sdk::canonical_ecmascript_identifier(written_callee, 256)
                .is_some_and(|canonical| canonical == written_callee)
        {
            return Err(TypeScriptProgramError::Source);
        }
        let invocation = source
            .text
            .get(callee.end..call.end)
            .ok_or(TypeScriptProgramError::Source)?;
        let annotation = target
            .get(name.end..declaration.end)
            .ok_or(TypeScriptProgramError::Source)?;
        let annotation = umd_trivia(annotation, cancellation)?
            .strip_prefix(':')
            .ok_or(TypeScriptProgramError::Source)?;
        if !umd_trivia(invocation, cancellation)?.starts_with(['(', '<'])
            || !written_call.ends_with(')')
            || umd_trivia(annotation, cancellation)?.is_empty()
            || written_declaration.ends_with([',', ';'])
        {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

fn validate_umd_constructor_alias_bindings(
    bindings: &[TypeScriptProgramUmdConstructorAliasBinding],
    program: &TypeScriptCapturedProgram,
    inventory: &Inventory<'_>,
    members: &BTreeSet<&str>,
    lookups: &[TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    if bindings.len() > MAX_UMD_CONSTRUCTOR_ALIAS_BINDINGS {
        return Err(TypeScriptProgramError::Limit);
    }
    if bindings.is_empty() {
        return Ok(());
    }
    let reads = program_source_reads(program, members, lookups, cancellation)?;
    let exports = program
        .export_equals_bindings
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|assignment| (assignment.source.as_str(), assignment))
        .collect::<BTreeMap<_, _>>();
    let mut sites = BTreeMap::new();
    for binding in bindings {
        cancellation.check()?;
        let (site, provider) = (binding.source.as_str(), binding.target.path.as_str());
        let assignment = exports
            .get(provider)
            .ok_or(TypeScriptProgramError::Identity)?;
        if !members.contains(site) || !members.contains(provider) {
            return Err(TypeScriptProgramError::Identity);
        }
        let source = inventory
            .files
            .get(site)
            .ok_or(TypeScriptProgramError::Identity)?;
        let target = inventory
            .files
            .get(provider)
            .ok_or(TypeScriptProgramError::Identity)?;
        if source.origin != TypeScriptProgramOrigin::Project
            || target.origin != TypeScriptProgramOrigin::Project
            || ![".ts", ".tsx", ".mts", ".cts"]
                .iter()
                .any(|extension| site.ends_with(extension))
            || [".d.ts", ".d.mts", ".d.cts"]
                .iter()
                .any(|extension| site.ends_with(extension))
        {
            return Err(TypeScriptProgramError::Source);
        }
        if !reads.contains(site) || !reads.contains(provider) {
            return Err(TypeScriptProgramError::Lookup);
        }
        let (construction, callee) = (binding.construction, binding.callee);
        let alias = TypeScriptProgramUmdTypeDeclaration {
            declaration: binding.target.declaration,
            name: binding.target.name,
        };
        source_range(construction, source.text)?;
        if !contains_range(construction, callee)
            || construction.start >= callee.start
            || umd_identifier(callee, source.text)? != binding.name
            || umd_declaration_name(alias, target.text)? != binding.name
            || !disjoint_ranges(alias.declaration, assignment.statement)
            || !disjoint_ranges(alias.declaration, assignment.target.declaration)
            || !disjoint_ranges(alias.declaration, assignment.namespace.declaration)
        {
            return Err(TypeScriptProgramError::Source);
        }
        // Nested constructions may overlap, while their written callee names
        // are distinct and ordered within each source.
        if sites
            .insert(site, callee.end)
            .is_some_and(|previous| previous > callee.start)
        {
            return Err(TypeScriptProgramError::Identity);
        }
        let prefix = source
            .text
            .get(construction.start..callee.start)
            .ok_or(TypeScriptProgramError::Source)?;
        if !keyword_trivia(prefix, "new", cancellation)?.is_empty() {
            return Err(TypeScriptProgramError::Source);
        }
        let suffix = source
            .text
            .get(callee.end..construction.end)
            .ok_or(TypeScriptProgramError::Source)?;
        let suffix = umd_trivia(suffix, cancellation)?;
        if !(suffix.is_empty()
            || (suffix.starts_with('(') && suffix.ends_with(')'))
            || (suffix.starts_with('<') && suffix.ends_with([')', '>'])))
        {
            return Err(TypeScriptProgramError::Source);
        }
        let mut prefix = target
            .text
            .get(alias.declaration.start..alias.name.start)
            .ok_or(TypeScriptProgramError::Source)?;
        for keyword in ["export", "as", "namespace"] {
            prefix = keyword_trivia(prefix, keyword, cancellation)?;
        }
        let suffix = target
            .text
            .get(alias.name.end..alias.declaration.end)
            .ok_or(TypeScriptProgramError::Source)?;
        if !prefix.is_empty() || !matches!(umd_trivia(suffix, cancellation)?, "" | ";") {
            return Err(TypeScriptProgramError::Source);
        }
    }
    Ok(())
}

fn keyword_trivia<'a>(
    text: &'a str,
    keyword: &str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    let rest = text
        .strip_prefix(keyword)
        .ok_or(TypeScriptProgramError::Source)?;
    let after = umd_trivia(rest, cancellation)?;
    if rest.len() == after.len() {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(after)
}

fn validate_export_equals_declaration(
    declaration: TypeScriptProgramUmdTypeDeclaration,
    text: &str,
    keywords: &[&str],
    cancellation: &Cancellation,
) -> Result<(), TypeScriptProgramError> {
    let mut prefix = text
        .get(declaration.declaration.start..declaration.name.start)
        .ok_or(TypeScriptProgramError::Source)?;
    let class = matches!(keywords, ["class"]);
    for modifier in ["declare", "abstract"] {
        if (modifier == "declare" || class)
            && let Some(rest) = prefix.strip_prefix(modifier)
        {
            let separated = umd_trivia(rest, cancellation)?;
            if separated.len() == rest.len() {
                return Err(TypeScriptProgramError::Source);
            }
            prefix = separated;
        }
    }
    let after_keyword = keywords
        .iter()
        .find_map(|&keyword| prefix.strip_prefix(keyword))
        .ok_or(TypeScriptProgramError::Source)?;
    let after_name = text
        .get(declaration.name.end..declaration.declaration.end)
        .ok_or(TypeScriptProgramError::Source)?;
    if after_keyword.is_empty()
        || !umd_trivia(after_keyword, cancellation)?.is_empty()
        || !after_name.ends_with('}')
        || (!class && !umd_trivia(after_name, cancellation)?.starts_with('{'))
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(())
}

fn program_source_reads<'a>(
    program: &TypeScriptCapturedProgram,
    members: &BTreeSet<&str>,
    lookups: &'a [TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<BTreeSet<&'a str>, TypeScriptProgramError> {
    bounded_program_source_reads::<false>(program, members, lookups, cancellation)
}

fn bounded_program_source_reads<'a, const REQUIRE_CLOSED: bool>(
    program: &TypeScriptCapturedProgram,
    members: &BTreeSet<&str>,
    lookups: &'a [TypeScriptProgramLookup],
    cancellation: &Cancellation,
) -> Result<BTreeSet<&'a str>, TypeScriptProgramError> {
    let configuration_end = program
        .configuration_lookup_end
        .ok_or(TypeScriptProgramError::Lookup)?;
    let configuration = lookups
        .get(program.lookup_start..configuration_end)
        .ok_or(TypeScriptProgramError::Lookup)?;
    let configuration_path = format!("{PROJECT_PREFIX}{}", program.config_path);
    let mut configuration_read = false;
    for lookup in configuration {
        cancellation.check()?;
        if REQUIRE_CLOSED && lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
        if lookup.path == configuration_path && positive_read(lookup) {
            configuration_read = true;
            if !REQUIRE_CLOSED {
                break;
            }
        }
    }
    if !configuration_read {
        return Err(TypeScriptProgramError::Lookup);
    }
    let mut program_reads = BTreeSet::new();
    for lookup in lookups
        .get(configuration_end..program.lookup_end)
        .ok_or(TypeScriptProgramError::Lookup)?
    {
        cancellation.check()?;
        if REQUIRE_CLOSED && lookup.outcome == TypeScriptProgramLookupOutcome::NotAdmitted {
            return Err(TypeScriptProgramError::Lookup);
        }
        if positive_read(lookup) && members.contains(lookup.path.as_str()) {
            program_reads.insert(lookup.path.as_str());
        }
    }
    Ok(program_reads)
}

fn positive_read(lookup: &TypeScriptProgramLookup) -> bool {
    lookup.operation == TypeScriptProgramLookupOperation::ReadFile
        && lookup.outcome == TypeScriptProgramLookupOutcome::Present
}

fn umd_identifier(
    range: TypeScriptProgramRange,
    text: &str,
) -> Result<&str, TypeScriptProgramError> {
    let name = source_range(range, text)?;
    if name.contains('\\')
        || !rootlight_adapter_sdk::canonical_ecmascript_identifier(name, 256)
            .is_some_and(|canonical| canonical == name)
    {
        return Err(TypeScriptProgramError::Source);
    }
    Ok(name)
}

fn umd_declaration_name(
    declaration: TypeScriptProgramUmdTypeDeclaration,
    text: &str,
) -> Result<&str, TypeScriptProgramError> {
    source_range(declaration.declaration, text)?;
    if declaration.declaration.start >= declaration.name.start
        || !contains_range(declaration.declaration, declaration.name)
    {
        return Err(TypeScriptProgramError::Source);
    }
    umd_identifier(declaration.name, text)
}

fn disjoint_ranges(first: TypeScriptProgramRange, second: TypeScriptProgramRange) -> bool {
    first.end <= second.start || second.end <= first.start
}

fn umd_trivia<'a>(
    mut text: &'a str,
    cancellation: &Cancellation,
) -> Result<&'a str, TypeScriptProgramError> {
    loop {
        cancellation.check()?;
        text = text.trim_start_matches(|ch| {
            matches!(
                ch,
                ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202f}'
                        | '\u{205f}'
                        | '\u{3000}'
                        | '\u{feff}'
            )
        });
        if let Some(comment) = text.strip_prefix("/*") {
            text = comment
                .split_once("*/")
                .ok_or(TypeScriptProgramError::Source)?
                .1;
        } else if let Some(comment) = text.strip_prefix("//") {
            let end = comment
                .find(['\r', '\n', '\u{2028}', '\u{2029}'])
                .ok_or(TypeScriptProgramError::Source)?;
            text = comment.get(end..).ok_or(TypeScriptProgramError::Source)?;
        } else {
            return Ok(text);
        }
    }
}
