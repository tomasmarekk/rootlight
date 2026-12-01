//! Correlation and refusal controls for hostile compiler-capture packets.
//! The successful fixture remains a capture with an unknown package lookup,
//! demonstrating that acceptance conveys no complete-build certification.

use rootlight_cancel::CancellationReason;
use serde_json::json;

use super::*;

#[path = "tests/aliased_imports.rs"]
mod aliased_imports;

#[path = "tests/property.rs"]
mod property;

#[path = "tests/jsx.rs"]
mod jsx;

#[path = "tests/library_keys.rs"]
mod library_keys;

#[path = "tests/local_keys.rs"]
mod local_keys;

#[path = "tests/package_context.rs"]
mod package_context;

#[path = "tests/interned.rs"]
mod interned;

#[path = "tests/lookup_paths.rs"]
mod lookup_paths;

#[path = "tests/umd_types.rs"]
mod umd_types;

#[path = "tests/export_equals.rs"]
mod export_equals;

#[path = "tests/augmented_reexports.rs"]
mod augmented_reexports;
#[path = "tests/default_function.rs"]
mod default_function;
#[path = "tests/direct_imported_class.rs"]
mod direct_imported_class;
#[path = "tests/direct_imported_function.rs"]
mod direct_imported_function;
#[path = "tests/explicit_interface_reexports.rs"]
mod explicit_interface_reexports;
#[path = "tests/star_reexports.rs"]
mod star_reexports;
#[path = "tests/vue_template.rs"]
mod vue_template;

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let text = "/*ðŸ˜€*/ import {value} from './va\\u006cue';\n";
    let statement_start = text.find("import").unwrap();
    let literal_start = text.find('\'').unwrap();
    let literal_end = text.rfind('\'').unwrap() + 1;
    let request = TypeScriptProgramRequest {
        schema: TYPESCRIPT_PROGRAM_REQUEST_SCHEMA.to_owned(),
        request_id: "request-1".to_owned(),
        compiler: TypeScriptProgramCompiler {
            version: TYPESCRIPT_PROGRAM_COMPILER_VERSION.to_owned(),
            bundle_digest: "ab".repeat(32),
        },
        profiles: vec![TypeScriptProgramProfile {
            id: "root".to_owned(),
            config_path: "tsconfig.json".to_owned(),
            options_overrides: serde_json::Map::new(),
        }],
        sources: vec![
            TypeScriptProgramSource {
                path: "tsconfig.json".to_owned(),
                text: "{\"files\":[\"src/main.ts\",\"src/value.ts\"]}".to_owned(),
                file_id: "file-config".to_owned(),
                content_hash: "b3_physical_config".to_owned(),
            },
            TypeScriptProgramSource {
                path: "src/main.ts".to_owned(),
                text: text.to_owned(),
                file_id: "file-main".to_owned(),
                content_hash: "b3_physical_utf16_main".to_owned(),
            },
            TypeScriptProgramSource {
                path: "src/value.ts".to_owned(),
                text: "export const value = 1;".to_owned(),
                file_id: "file-value".to_owned(),
                content_hash: "b3_physical_value".to_owned(),
            },
        ],
        libraries: vec![TypeScriptProgramLibrary {
            path: "lib/lib.es5.d.ts".to_owned(),
            text: "interface Object {}".to_owned(),
            content_hash: "b3_library".to_owned(),
        }],
        package_context: None,
        lookup_encoding: None,
        limits: TypeScriptProgramLimits {
            max_lookups: 128,
            max_output_bytes: 64 * 1024,
            max_program_files: 16,
            max_programs: 4,
        },
    };
    let result = TypeScriptProgramResult {
        schema: TYPESCRIPT_PROGRAM_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        compiler_version: request.compiler.version.clone(),
        bundle_digest: request.compiler.bundle_digest.clone(),
        programs: vec![TypeScriptCapturedProgram {
            id: "root".to_owned(),
            config_path: "tsconfig.json".to_owned(),
            effective_options: serde_json::from_value(json!({"moduleResolution": 2})).unwrap(),
            root_files: vec!["/__rootlight_project__/src/main.ts".to_owned()],
            source_files: vec![
                TypeScriptProgramMember {
                    path: "/__rootlight_project__/src/main.ts".to_owned(),
                    origin: TypeScriptProgramOrigin::Project,
                    file_id: Some("file-main".to_owned()),
                    content_hash: "b3_physical_utf16_main".to_owned(),
                    sha256: None,
                },
                TypeScriptProgramMember {
                    path: "/__rootlight_project__/src/value.ts".to_owned(),
                    origin: TypeScriptProgramOrigin::Project,
                    file_id: Some("file-value".to_owned()),
                    content_hash: "b3_physical_value".to_owned(),
                    sha256: None,
                },
                TypeScriptProgramMember {
                    path: "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned(),
                    origin: TypeScriptProgramOrigin::CompilerLibrary,
                    file_id: None,
                    content_hash: "b3_library".to_owned(),
                    sha256: None,
                },
            ],
            imports: vec![TypeScriptProgramImport {
                importer: "/__rootlight_project__/src/main.ts".to_owned(),
                statement_start,
                statement_end: text.len() - 1,
                literal_start,
                literal_end,
                literal: "./value".to_owned(),
                target: Some("/__rootlight_project__/src/value.ts".to_owned()),
                compiler_import: None,
                side_effect_only: None,
                symbol_declaration_files: vec!["/__rootlight_project__/src/value.ts".to_owned()],
                lookup_start: 2,
                lookup_end: 4,
            }],
            imported_keys: None,
            jsx_bindings: None,
            property_bindings: None,
            member_bindings: None,
            umd_type_bindings: None,
            export_equals_bindings: None,
            export_equals_named_type_bindings: None,
            umd_constructor_alias_bindings: None,
            package_global_calls: None,
            vue_template_witnesses: None,
            aliased_import_bindings: None,
            unaliased_augmented_import_bindings: None,
            direct_imported_class_constructions: None,
            project_type_references: None,
            project_ambient_call_references: None,
            project_local_overload_calls: None,
            project_ambient_receiver_reads: None,
            default_function_constructions: None,
            direct_imported_function_calls: None,
            explicit_named_interface_reexports: None,
            star_function_reexports: None,
            explicit_augmented_interface_reexports: None,
            library_keys: None,
            local_keys: None,
            diagnostics: Vec::new(),
            lookup_start: 0,
            lookup_end: 4,
            configuration_lookup_end: None,
            configuration_diagnostics: None,
        }],
        lookups: vec![
            TypeScriptProgramLookup {
                operation: TypeScriptProgramLookupOperation::ReadFile,
                path: "/__rootlight_project__/tsconfig.json".to_owned(),
                outcome: TypeScriptProgramLookupOutcome::Present,
                content_hash: Some("b3_physical_config".to_owned()),
                origin: None,
                context_digest: None,
                sha256: None,
            },
            TypeScriptProgramLookup {
                operation: TypeScriptProgramLookupOperation::ReadFile,
                path: "/__rootlight_project__/src/main.ts".to_owned(),
                outcome: TypeScriptProgramLookupOutcome::Present,
                content_hash: Some("b3_physical_utf16_main".to_owned()),
                origin: None,
                context_digest: None,
                sha256: None,
            },
            TypeScriptProgramLookup {
                operation: TypeScriptProgramLookupOperation::FileExists,
                path: "/__rootlight_project__/src/value.ts".to_owned(),
                outcome: TypeScriptProgramLookupOutcome::Present,
                content_hash: Some("b3_physical_value".to_owned()),
                origin: None,
                context_digest: None,
                sha256: None,
            },
            TypeScriptProgramLookup {
                operation: TypeScriptProgramLookupOperation::DirectoryExists,
                path: "/node_modules".to_owned(),
                outcome: TypeScriptProgramLookupOutcome::NotAdmitted,
                content_hash: None,
                origin: None,
                context_digest: None,
                sha256: None,
            },
        ],
        package_context: None,
        scope: "compiler_program_only".to_owned(),
    };
    (request, result)
}

fn decode(
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
) -> Result<TypeScriptProgramResult, TypeScriptProgramError> {
    decode_typescript_program_result(
        request,
        &serde_json::to_vec(result).unwrap(),
        &Cancellation::new(),
    )
}

fn imported_key_fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let main = "/*ðŸ˜€*/ import type {value as Renamed} from './value'; export type Shape = {[Renamed]?: true};";
    let target = "export declare const value: unique symbol;";
    request.sources[1].text = main.to_owned();
    request.sources[2].text = target.to_owned();
    let range = |text: &str, part: &str| {
        let start = text.find(part).unwrap();
        TypeScriptProgramRange {
            start,
            end: start + part.len(),
        }
    };
    let statement = range(main, "import type {value as Renamed} from './value';");
    let bracketed_name = range(main, "[Renamed]");
    let literal = range(main, "'./value'");
    let program = &mut result.programs[0];
    let import = &mut program.imports[0];
    import.statement_start = statement.start;
    import.statement_end = statement.end;
    import.literal_start = literal.start;
    import.literal_end = literal.end;
    import.compiler_import = Some(true);
    program.imported_keys = Some(vec![TypeScriptProgramImportedKey {
        importer: "/__rootlight_project__/src/main.ts".to_owned(),
        property: range(main, "[Renamed]?: true"),
        bracketed_name,
        key_use: TypeScriptProgramRange {
            start: bracketed_name.start + 1,
            end: bracketed_name.end - 1,
        },
        import_statement: statement,
        import_specifier: range(main, "value as Renamed"),
        import_local_name: range(main, "Renamed"),
        imported_name_span: range(main, "value"),
        local_name: "Renamed".to_owned(),
        imported_name: "value".to_owned(),
        module: "./value".to_owned(),
        target: TypeScriptProgramUniqueSymbolTarget {
            path: "/__rootlight_project__/src/value.ts".to_owned(),
            declaration: range(target, "value: unique symbol"),
            name: range(target, "value"),
            annotation: range(target, "unique symbol"),
        },
    }]);
    (request, result)
}

#[test]
fn compiler_capture_correlates_imported_unique_symbol_key_ranges_and_legacy_absence() {
    let (request, mut result) = imported_key_fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].imported_keys = Some(Vec::new());
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].imported_keys = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
    assert!(
        serde_json::to_value(&result).unwrap()["programs"][0]
            .get("imported_keys")
            .is_none()
    );
}

#[test]
fn compiler_capture_rejects_foreign_duplicate_and_malformed_imported_key_witnesses() {
    let (request, result) = imported_key_fixture();
    for mutate in [
        |key: &mut TypeScriptProgramImportedKey| key.property.end = usize::MAX,
        |key: &mut TypeScriptProgramImportedKey| key.property.start = 3,
        |key: &mut TypeScriptProgramImportedKey| key.bracketed_name = key.property,
        |key: &mut TypeScriptProgramImportedKey| key.key_use = key.bracketed_name,
        |key: &mut TypeScriptProgramImportedKey| key.import_specifier = key.import_statement,
        |key: &mut TypeScriptProgramImportedKey| key.import_local_name.end += 1,
        |key: &mut TypeScriptProgramImportedKey| key.imported_name_span.start += 1,
        |key: &mut TypeScriptProgramImportedKey| key.local_name.push('\0'),
        |key: &mut TypeScriptProgramImportedKey| key.imported_name = "other".to_owned(),
        |key: &mut TypeScriptProgramImportedKey| key.module = "./other".to_owned(),
        |key: &mut TypeScriptProgramImportedKey| key.target.path = key.importer.clone(),
        |key: &mut TypeScriptProgramImportedKey| {
            key.target.path = "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned()
        },
        |key: &mut TypeScriptProgramImportedKey| key.target.declaration.end = usize::MAX,
        |key: &mut TypeScriptProgramImportedKey| key.target.name = key.target.annotation,
        |key: &mut TypeScriptProgramImportedKey| key.target.annotation.start += 1,
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].imported_keys.as_mut().unwrap()[0]);
        assert!(decode(&request, &changed).is_err());
    }
    let mut duplicate = result.clone();
    let keys = duplicate.programs[0].imported_keys.as_mut().unwrap();
    keys.push(keys[0].clone());
    assert!(decode(&request, &duplicate).is_err());
    for compiler_import in [None, Some(false)] {
        let mut changed = result.clone();
        changed.programs[0].imports[0].compiler_import = compiler_import;
        assert!(decode(&request, &changed).is_err());
    }
    let mut wrong_hash = result.clone();
    wrong_hash.programs[0].source_files[1].content_hash = "foreign".to_owned();
    assert!(decode(&request, &wrong_hash).is_err());
}

#[test]
fn compiler_capture_retains_physical_identity_and_unknown_environment_without_certifying_it() {
    let (request, result) = fixture();
    let encoded = request.encode(&Cancellation::new()).unwrap();
    assert_eq!(
        serde_json::from_slice::<TypeScriptProgramRequest>(&encoded).unwrap(),
        request
    );
    let captured = decode(&request, &result).unwrap();
    assert_eq!(captured, result);
    assert_eq!(
        captured.lookups[3].outcome,
        TypeScriptProgramLookupOutcome::NotAdmitted
    );
    assert_eq!(captured.programs[0].imports[0].literal, "./value");
    assert_eq!(
        captured.programs[0].source_files[0].content_hash,
        "b3_physical_utf16_main"
    );
}

#[test]
fn compiler_capture_optional_config_and_import_observations_preserve_old_packets() {
    let (request, mut result) = fixture();
    let old = serde_json::to_value(&result).unwrap();
    assert!(old["programs"][0].get("configuration_lookup_end").is_none());
    assert!(old["programs"][0].get("imported_keys").is_none());
    assert!(
        old["programs"][0]
            .get("configuration_diagnostics")
            .is_none()
    );
    assert!(
        old["programs"][0]["imports"][0]
            .get("compiler_import")
            .is_none()
    );
    assert!(
        old["programs"][0]["imports"][0]
            .get("side_effect_only")
            .is_none()
    );
    let retained = decode(&request, &result).unwrap();
    assert_eq!(retained.programs[0].configuration_lookup_end, None);
    assert_eq!(retained.programs[0].imported_keys, None);
    assert_eq!(retained.programs[0].configuration_diagnostics, None);
    assert_eq!(retained.programs[0].imports[0].compiler_import, None);
    assert_eq!(retained.programs[0].imports[0].side_effect_only, None);

    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(vec![TypeScriptProgramDiagnostic {
        code: 5083,
        category: "error".to_owned(),
        message: "Cannot read an inherited configuration.".to_owned(),
    }]);
    program.imports[0].compiler_import = Some(true);
    assert_eq!(decode(&request, &result).unwrap(), result);
    // Syntax observation cannot make config errors or missing environment vanish.
    assert_eq!(
        result.lookups[3].outcome,
        TypeScriptProgramLookupOutcome::NotAdmitted
    );
    result.programs[0].imports[0].compiler_import = Some(false);
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn compiler_capture_side_effect_observation_requires_a_compiler_import() {
    let (request, mut result) = fixture();
    result.programs[0].imports[0].side_effect_only = Some(true);
    for compiler_import in [None, Some(false)] {
        result.programs[0].imports[0].compiler_import = compiler_import;
        assert!(matches!(
            decode(&request, &result),
            Err(TypeScriptProgramError::Source)
        ));
    }
    result.programs[0].imports[0].compiler_import = Some(true);
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].imports[0].side_effect_only = Some(false);
    result.programs[0].imports[0].compiler_import = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn compiler_capture_rejects_config_trace_donation_and_invalid_config_diagnostics() {
    let (request, mut result) = fixture();
    result.programs[0].configuration_lookup_end = Some(1);
    result.programs[0].configuration_diagnostics = Some(Vec::new());
    result.programs[0].imports[0].compiler_import = Some(true);
    assert_eq!(decode(&request, &result).unwrap(), result);
    for end in [3, 5, usize::MAX] {
        let mut changed = result.clone();
        changed.programs[0].configuration_lookup_end = Some(end);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    for diagnostic in [
        TypeScriptProgramDiagnostic {
            code: 5083,
            category: "verified".to_owned(),
            message: "invalid category".to_owned(),
        },
        TypeScriptProgramDiagnostic {
            code: 5083,
            category: "error".to_owned(),
            message: "x".repeat(8193),
        },
        TypeScriptProgramDiagnostic {
            code: 5083,
            category: "error".to_owned(),
            message: "invalid\0diagnostic".to_owned(),
        },
    ] {
        let mut changed = result.clone();
        changed.programs[0].configuration_diagnostics = Some(vec![diagnostic]);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Limit)
        ));
    }
}

#[test]
fn compiler_capture_rejects_replayed_compiler_profiles_members_and_targets() {
    let (request, result) = fixture();
    for mutate in [
        |result: &mut TypeScriptProgramResult| result.request_id = "another".to_owned(),
        |result: &mut TypeScriptProgramResult| result.compiler_version = "5.9.3".to_owned(),
        |result: &mut TypeScriptProgramResult| result.bundle_digest = "cd".repeat(32),
        |result: &mut TypeScriptProgramResult| result.programs[0].id = "unrequested".to_owned(),
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files[0].file_id = Some("wrong".to_owned())
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files[0].content_hash = "stale".to_owned()
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files[2].origin = TypeScriptProgramOrigin::Project
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].imports[0].target =
                Some("/__rootlight_project__/not-captured.ts".to_owned())
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].imports[0]
                .symbol_declaration_files
                .push("/__rootlight_project__/not-captured.ts".to_owned())
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Identity)
        ));
    }
    let mut changed = result;
    changed.programs.clear();
    assert!(matches!(
        decode(&request, &changed),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn compiler_capture_rejects_wrong_utf8_literal_boundaries_and_lookup_donation() {
    let (request, result) = fixture();
    for mutate in [
        |result: &mut TypeScriptProgramResult| result.programs[0].imports[0].statement_start = 3,
        |result: &mut TypeScriptProgramResult| result.programs[0].imports[0].literal_end += 1,
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].imports[0].literal = "./other".to_owned()
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Source)
        ));
    }
    for mutate in [
        |result: &mut TypeScriptProgramResult| result.programs[0].lookup_start = 1,
        |result: &mut TypeScriptProgramResult| result.programs[0].lookup_end += 1,
        |result: &mut TypeScriptProgramResult| result.programs[0].imports[0].lookup_end += 1,
        |result: &mut TypeScriptProgramResult| {
            result.lookups[2].content_hash = Some("stale".to_owned())
        },
        |result: &mut TypeScriptProgramResult| {
            result.lookups[3].outcome = TypeScriptProgramLookupOutcome::KnownAbsent
        },
        |result: &mut TypeScriptProgramResult| {
            result.lookups[0].outcome = TypeScriptProgramLookupOutcome::NotAdmitted
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
}

#[test]
fn compiler_capture_request_refuses_duplicate_sources_paths_and_unbounded_options() {
    let (request, _) = fixture();
    for mutate in [
        |request: &mut TypeScriptProgramRequest| {
            request.sources[1].path = "../outside.ts".to_owned()
        },
        |request: &mut TypeScriptProgramRequest| {
            request.libraries[0].path = "../lib.es5.d.ts".to_owned()
        },
        |request: &mut TypeScriptProgramRequest| {
            request.profiles[0].config_path = "config.js".to_owned()
        },
        |request: &mut TypeScriptProgramRequest| {
            request.sources[2].file_id = request.sources[1].file_id.clone()
        },
        |request: &mut TypeScriptProgramRequest| request.limits.max_programs = 0,
    ] {
        let mut changed = request.clone();
        mutate(&mut changed);
        assert!(changed.validate(&Cancellation::new()).is_err());
    }
    let mut changed = request;
    let mut value = json!(true);
    for _ in 0..50 {
        value = json!([value]);
    }
    changed.profiles[0]
        .options_overrides
        .insert("nested".to_owned(), value);
    assert!(matches!(
        changed.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn compiler_capture_rejects_unknown_claim_fields_output_limits_and_cancellation() {
    let (mut request, result) = fixture();
    let mut value = serde_json::to_value(&result).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("verified".to_owned(), json!(true));
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&value).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    request.limits.max_output_bytes = 32;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        request.encode(&cancellation),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}

#[test]
fn compiler_failure_is_typed_correlated_and_bounded() {
    let (request, _) = fixture();
    let failure = TypeScriptProgramFailure {
        schema: TYPESCRIPT_PROGRAM_FAILURE_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        code: TypeScriptProgramFailureCode::UnsupportedOptions,
        message: "unsupported compiler module resolution mode".to_owned(),
    };
    let bytes = serde_json::to_vec(&failure).unwrap();
    assert_eq!(
        decode_typescript_program_failure(&request, &bytes, &Cancellation::new()).unwrap(),
        failure
    );
    let mut stale = failure;
    stale.request_id = "another".to_owned();
    assert!(matches!(
        decode_typescript_program_failure(
            &request,
            &serde_json::to_vec(&stale).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn compiler_capture_keeps_missing_explicit_roots_and_equivalent_cached_import_traces() {
    let (mut request, mut result) = fixture();
    request.sources[0].text = "{\"files\":[\"src/main.ts\",\"src/missing.ts\"]}".to_owned();
    let missing = "/__rootlight_project__/src/missing.ts".to_owned();
    result.programs[0].root_files.push(missing.clone());
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
    result.lookups.push(TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::FileExists,
        path: missing,
        outcome: TypeScriptProgramLookupOutcome::KnownAbsent,
        content_hash: None,
        origin: None,
        context_digest: None,
        sha256: None,
    });
    result.programs[0].lookup_end += 1;
    result.programs[0]
        .diagnostics
        .push(TypeScriptProgramDiagnostic {
            code: 6053,
            category: "error".to_owned(),
            message: "explicit root is absent from the capture".to_owned(),
        });
    assert_eq!(decode(&request, &result).unwrap(), result);

    let second = "import {value as second} from './value';";
    let offset = request.sources[1].text.len();
    request.sources[1].text.push_str(second);
    let mut import = result.programs[0].imports[0].clone();
    import.statement_start = offset;
    import.statement_end = offset + second.len();
    import.literal_start = offset + second.find('\'').unwrap();
    import.literal_end = offset + second.rfind('\'').unwrap() + 1;
    result.programs[0].imports.push(import);
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].imports[1].target = None;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
}

#[test]
fn compiler_capture_retains_more_than_4096_diagnostics_within_the_exact_packet_budget() {
    let (mut request, mut result) = fixture();
    result.programs[0].diagnostics = (0..4097)
        .map(|index| TypeScriptProgramDiagnostic {
            code: 2304,
            category: "error".to_owned(),
            message: format!("captured missing declaration {index}"),
        })
        .collect();
    let bytes = serde_json::to_vec(&result).unwrap();
    request.limits.max_output_bytes = bytes.len();
    let captured =
        decode_typescript_program_result(&request, &bytes, &Cancellation::new()).unwrap();
    assert_eq!(captured.programs[0].diagnostics.len(), 4097);
    assert_eq!(captured, result);
    request.limits.max_output_bytes -= 1;
    assert!(matches!(
        decode_typescript_program_result(&request, &bytes, &Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn compiler_capture_matches_driver_limit_and_inventory_boundaries_before_launch() {
    let (mut request, _) = fixture();
    request.limits = TypeScriptProgramLimits {
        max_lookups: 100_000,
        max_output_bytes: 16 * 1024 * 1024,
        max_program_files: 8192,
        max_programs: 16,
    };
    request.validate(&Cancellation::new()).unwrap();
    for mutate in [
        |request: &mut TypeScriptProgramRequest| request.limits.max_lookups += 1,
        |request: &mut TypeScriptProgramRequest| request.limits.max_output_bytes += 1,
        |request: &mut TypeScriptProgramRequest| request.limits.max_program_files += 1,
        |request: &mut TypeScriptProgramRequest| request.limits.max_programs += 1,
    ] {
        let mut changed = request.clone();
        mutate(&mut changed);
        assert!(matches!(
            changed.validate(&Cancellation::new()),
            Err(TypeScriptProgramError::Limit)
        ));
    }
    for index in 1..16 {
        let mut profile = request.profiles[0].clone();
        profile.id = format!("profile-{index}");
        request.profiles.push(profile);
    }
    request.validate(&Cancellation::new()).unwrap();
    let mut excessive = request.clone();
    excessive.profiles.push(TypeScriptProgramProfile {
        id: "profile-over-limit".to_owned(),
        config_path: "tsconfig.json".to_owned(),
        options_overrides: serde_json::Map::new(),
    });
    assert!(matches!(
        excessive.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));

    request.sources.truncate(1);
    for index in 1..4096 {
        request.sources.push(TypeScriptProgramSource {
            path: format!("src/member-{index}.ts"),
            text: String::new(),
            file_id: format!("file-{index}"),
            content_hash: "b3_captured_source".to_owned(),
        });
    }
    for index in 1..512 {
        request.libraries.push(TypeScriptProgramLibrary {
            path: format!("lib/lib.member-{index}.d.ts"),
            text: String::new(),
            content_hash: "b3_captured_library".to_owned(),
        });
    }
    request.validate(&Cancellation::new()).unwrap();
    let mut excessive = request.clone();
    excessive.sources.push(TypeScriptProgramSource {
        path: "src/over-limit.ts".to_owned(),
        text: String::new(),
        file_id: "file-over-limit".to_owned(),
        content_hash: "b3_captured_source".to_owned(),
    });
    assert!(matches!(
        excessive.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    request.libraries.push(TypeScriptProgramLibrary {
        path: "lib/lib.over-limit.d.ts".to_owned(),
        text: String::new(),
        content_hash: "b3_captured_library".to_owned(),
    });
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn compiler_capture_source_workspace_and_serialized_packet_have_independent_limits() {
    let (mut request, _) = fixture();
    let one_mib = 1024 * 1024;
    request.sources[1].text = "a".repeat(one_mib);
    request.validate(&Cancellation::new()).unwrap();
    request.sources[1].text.push('a');
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));

    request.sources.truncate(1);
    request.libraries.clear();
    let config_bytes = request.sources[0].text.len();
    for index in 0..16 {
        request.sources.push(TypeScriptProgramSource {
            path: format!("src/large-{index}.ts"),
            text: "a".repeat(if index == 15 {
                one_mib - config_bytes
            } else {
                one_mib
            }),
            file_id: format!("large-{index}"),
            content_hash: "b3_physical_large_source".to_owned(),
        });
    }
    request.validate(&Cancellation::new()).unwrap();
    request.sources.last_mut().unwrap().text.push('a');
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    request.sources.last_mut().unwrap().text.pop();

    let encoded_bytes = serde_json::to_vec(&request).unwrap().len();
    let overhead = encoded_bytes - TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES;
    let last = &mut request.sources.last_mut().unwrap().text;
    last.truncate(last.len() - overhead);
    let exact = request.encode(&Cancellation::new()).unwrap();
    assert_eq!(exact.len(), 16 * 1024 * 1024);
    drop(exact);
    request.sources.last_mut().unwrap().text.push('a');
    request.validate(&Cancellation::new()).unwrap();
    assert!(matches!(
        request.encode(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));

    request.sources.truncate(10);
    assert!(
        request
            .sources
            .iter()
            .map(|source| source.text.len())
            .sum::<usize>()
            > 8 * one_mib
    );
    request.encode(&Cancellation::new()).unwrap();
}

#[test]
fn compiler_capture_options_depth_allows_fixed_wire_wrappers_but_refuses_one_more_level() {
    let (mut request, mut result) = fixture();
    let mut value = json!({});
    for _ in 0..31 {
        value = json!({"nested": value});
    }
    request.profiles[0]
        .options_overrides
        .insert("nested".to_owned(), value);
    request.validate(&Cancellation::new()).unwrap();
    result.programs[0].effective_options = request.profiles[0].options_overrides.clone();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let value = request.profiles[0]
        .options_overrides
        .remove("nested")
        .unwrap();
    request.profiles[0]
        .options_overrides
        .insert("nested".to_owned(), json!({"nested": value}));
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    let packet = [vec![b'['; 37], vec![b']'; 37]].concat();
    assert!(matches!(
        super::validation::packet(&packet, packet.len()),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn compiler_program_templates_require_empty_sources_without_weakening_executable_requests() {
    let (mut template, _) = fixture();
    let captured_config = template.sources[0].clone();
    template.sources.clear();
    template.validate_template(&Cancellation::new()).unwrap();
    let bytes = template.encode_template(&Cancellation::new()).unwrap();
    let decoded: TypeScriptProgramRequest = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, template);
    assert!(decoded.sources.is_empty());
    assert_eq!(decoded.profiles[0].config_path, "tsconfig.json");
    assert!(matches!(
        template.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Identity)
    ));
    assert!(matches!(
        template.encode(&Cancellation::new()),
        Err(TypeScriptProgramError::Identity)
    ));
    template.sources.push(captured_config);
    template.validate(&Cancellation::new()).unwrap();
    assert!(matches!(
        template.validate_template(&Cancellation::new()),
        Err(TypeScriptProgramError::Identity)
    ));
    assert!(matches!(
        template.encode_template(&Cancellation::new()),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn compiler_program_templates_preserve_profile_library_and_serialized_resource_guards() {
    let (mut template, _) = fixture();
    template.sources.clear();
    for mutate in [
        |template: &mut TypeScriptProgramRequest| template.compiler.version = "5.9.3".to_owned(),
        |template: &mut TypeScriptProgramRequest| template.profiles[0].id.clear(),
        |template: &mut TypeScriptProgramRequest| {
            template.profiles[0].config_path = "../tsconfig.json".to_owned();
        },
        |template: &mut TypeScriptProgramRequest| {
            template.profiles[0].config_path = "config.js".to_owned();
        },
        |template: &mut TypeScriptProgramRequest| {
            template.libraries[0].path = "lib/compiler.js".to_owned();
        },
        |template: &mut TypeScriptProgramRequest| {
            template.libraries[0].text = "a".repeat(1024 * 1024 + 1);
        },
        |template: &mut TypeScriptProgramRequest| {
            template
                .libraries
                .resize(513, template.libraries[0].clone());
        },
        |template: &mut TypeScriptProgramRequest| template.limits.max_lookups = 100_001,
    ] {
        let mut changed = template.clone();
        mutate(&mut changed);
        assert!(changed.validate_template(&Cancellation::new()).is_err());
    }
    template.libraries = (0..3)
        .map(|index| TypeScriptProgramLibrary {
            path: format!("lib/lib.large-{index}.d.ts"),
            text: "\0".repeat(1024 * 1024),
            content_hash: "b3_captured_library".to_owned(),
        })
        .collect();
    template.validate_template(&Cancellation::new()).unwrap();
    assert!(matches!(
        template.encode_template(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
}

mod project_type_references;
