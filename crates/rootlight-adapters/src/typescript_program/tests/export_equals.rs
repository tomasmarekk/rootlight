//! Direct export-assignment evidence must name a current same-file Class and Namespace.

use super::*;

const PATH: &str = "/__rootlight_project__/src/value.d.ts";
const NAMESPACE: &str = "declare namespace Kit { export type Label = string; }";
const CLASS: &str = "declare abstract class Kit {}";
const STATEMENT: &str = "export /* outward */ = /* local */ Kit;";
const SOURCE: &str = "/* λ🧭 */\ndeclare namespace Kit { export type Label = string; }\n\
    declare abstract class Kit {}\nexport /* outward */ = /* local */ Kit;";

fn range(text: &str, part: &str) -> TypeScriptProgramRange {
    let start = text.find(part).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + part.len(),
    }
}

fn named(part: &str) -> TypeScriptProgramUmdTypeDeclaration {
    let declaration = range(SOURCE, part);
    let start = declaration.start + part.find("Kit").unwrap();
    TypeScriptProgramUmdTypeDeclaration {
        declaration,
        name: TypeScriptProgramRange {
            start,
            end: start + "Kit".len(),
        },
    }
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    request.sources[0].text = "{\"files\":[\"src/main.ts\",\"src/value.d.ts\"]}".to_owned();
    request.sources[1].text = "export {};".to_owned();
    request.sources[2].text = SOURCE.to_owned();
    request.sources[2].path = "src/value.d.ts".to_owned();
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    result.lookups[2].path = PATH.to_owned();
    let program = &mut result.programs[0];
    program.imports.clear();
    program.root_files.push(PATH.to_owned());
    program.source_files[1].path = PATH.to_owned();
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    let statement = named(STATEMENT);
    program.export_equals_bindings = Some(vec![TypeScriptProgramExportEqualsBinding {
        source: PATH.to_owned(),
        statement: statement.declaration,
        operand: statement.name,
        name: "Kit".to_owned(),
        target: named(CLASS),
        namespace: named(NAMESPACE),
    }]);
    (request, result)
}

#[test]
fn export_equals_packets_validate_current_json_and_older_omission() {
    let (request, mut result) = fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let binding = &result.programs[0].export_equals_bindings.as_ref().unwrap()[0];
    assert_ne!(
        binding.operand.start,
        SOURCE[..binding.operand.start].encode_utf16().count()
    );
    result.programs[0].export_equals_bindings = None;
    let encoded = serde_json::to_value(&result).unwrap();
    assert!(
        encoded["programs"][0]
            .get("export_equals_bindings")
            .is_none()
    );
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn export_equals_packets_refuse_stale_or_role_mismatched_geometry() {
    let (request, result) = fixture();
    for mutate in [
        |row: &mut TypeScriptProgramExportEqualsBinding| row.statement.end -= 1,
        |row: &mut TypeScriptProgramExportEqualsBinding| row.operand = row.target.name,
        |row: &mut TypeScriptProgramExportEqualsBinding| {
            std::mem::swap(&mut row.target, &mut row.namespace);
        },
        |row: &mut TypeScriptProgramExportEqualsBinding| row.name = "Other".to_owned(),
        |row: &mut TypeScriptProgramExportEqualsBinding| row.target.declaration.start = 4,
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].export_equals_bindings.as_mut().unwrap()[0]);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Source)
        ));
    }
    let mut changed = request.clone();
    changed.sources[2].text = SOURCE.replace(" = ", " : ");
    assert!(matches!(
        decode(&changed, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn export_equals_packets_require_own_program_membership_and_read_phases() {
    let (request, result) = fixture();
    let mut without_member = result.clone();
    without_member.programs[0].source_files.remove(1);
    without_member.programs[0]
        .root_files
        .retain(|path| path != PATH);
    assert!(matches!(
        decode(&request, &without_member),
        Err(TypeScriptProgramError::Identity)
    ));
    for index in [0, 2] {
        let mut occupancy = result.clone();
        occupancy.lookups[index].operation = TypeScriptProgramLookupOperation::FileExists;
        assert!(matches!(
            decode(&request, &occupancy),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut wrong_phase = result.clone();
    wrong_phase.programs[0].configuration_lookup_end = Some(3);
    assert!(matches!(
        decode(&request, &wrong_phase),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut wrong_bundle = result;
    wrong_bundle.bundle_digest = "cd".repeat(32);
    assert!(matches!(
        decode(&request, &wrong_bundle),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn export_equals_packets_reject_repeat_sources_excess_rows_and_unknown_fields() {
    let (mut request, mut result) = fixture();
    let mut raw = serde_json::to_value(&result).unwrap();
    raw["programs"][0]["export_equals_bindings"][0]["target"]["path"] = json!(PATH);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&raw).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    let rows = result.programs[0].export_equals_bindings.as_mut().unwrap();
    rows.push(rows[0].clone());
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let rows = result.programs[0].export_equals_bindings.as_mut().unwrap();
    rows.resize(4097, rows[0].clone());
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
}

const TYPE_IMPORTER: &str = "/__rootlight_project__/src/main.ts";
const TYPE_PROVIDER: &str = "/* λ🧭 */\ndeclare namespace Kit { export type Label = string; export type Detail<T> = T; }\n\
    declare abstract class Kit {}\nexport /* outward */ = /* local */ Kit;";
const TYPE_CONSUMER: &str = "/* λ🧭 */ import { Label, type Detail, } from './value';\n\
    export type Output = Detail<Label>;";
const TYPE_NAMESPACE: &str =
    "declare namespace Kit { export type Label = string; export type Detail<T> = T; }";

fn type_decl(text: &str, excerpt: &str, name: &str) -> TypeScriptProgramUmdTypeDeclaration {
    let declaration = range(text, excerpt);
    let relative = range(excerpt, name);
    TypeScriptProgramUmdTypeDeclaration {
        declaration,
        name: TypeScriptProgramRange {
            start: declaration.start + relative.start,
            end: declaration.start + relative.end,
        },
    }
}

fn named_type_fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    request.sources[1].text = TYPE_CONSUMER.to_owned();
    request.sources[2].text = TYPE_PROVIDER.to_owned();
    let program = &mut result.programs[0];
    let assignment = &mut program.export_equals_bindings.as_mut().unwrap()[0];
    assignment.target = type_decl(TYPE_PROVIDER, CLASS, "Kit");
    assignment.namespace = type_decl(TYPE_PROVIDER, TYPE_NAMESPACE, "Kit");
    let statement = type_decl(TYPE_PROVIDER, STATEMENT, "Kit");
    assignment.statement = statement.declaration;
    assignment.operand = statement.name;
    let consumer_statement = range(
        TYPE_CONSUMER,
        "import { Label, type Detail, } from './value';",
    );
    let module = range(TYPE_CONSUMER, "'./value'");
    program.imports.push(TypeScriptProgramImport {
        importer: TYPE_IMPORTER.to_owned(),
        statement_start: consumer_statement.start,
        statement_end: consumer_statement.end,
        literal_start: module.start,
        literal_end: module.end,
        literal: "./value".to_owned(),
        target: Some(PATH.to_owned()),
        compiler_import: Some(true),
        side_effect_only: Some(false),
        symbol_declaration_files: vec![PATH.to_owned()],
        lookup_start: 2,
        lookup_end: 3,
    });
    program.export_equals_named_type_bindings = Some(
        [
            ("Label", "export type Label = string;", false),
            ("Detail", "export type Detail<T> = T;", true),
        ]
        .into_iter()
        .map(|(name, declaration, import_type_only)| {
            TypeScriptProgramExportEqualsNamedTypeBinding {
                importer: TYPE_IMPORTER.to_owned(),
                statement: consumer_statement,
                module,
                imported: range(TYPE_CONSUMER, name),
                name: name.to_owned(),
                import_type_only,
                provider: PATH.to_owned(),
                target: type_decl(TYPE_PROVIDER, declaration, name),
            }
        })
        .collect(),
    );
    (request, result)
}

#[test]
fn export_equals_named_types_admit_current_utf8_rows_and_legacy_omission() {
    let (request, mut result) = named_type_fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].export_equals_named_type_bindings = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn export_equals_named_types_refuse_partial_mixed_or_stale_rows() {
    let (request, result) = named_type_fixture();
    for mutate in [
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows.pop();
        },
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows.push(rows[0].clone());
        },
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows.swap(0, 1);
        },
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows[1].import_type_only = false;
        },
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows[0].target = rows[1].target;
        },
        |rows: &mut Vec<TypeScriptProgramExportEqualsNamedTypeBinding>| {
            rows[1].provider = TYPE_IMPORTER.to_owned();
        },
    ] {
        let mut changed = result.clone();
        mutate(
            changed.programs[0]
                .export_equals_named_type_bindings
                .as_mut()
                .unwrap(),
        );
        assert!(decode(&request, &changed).is_err());
    }
    let mut changed = request.clone();
    changed.sources[2].text = TYPE_PROVIDER.replacen("export type Label", "       type Label", 1);
    assert!(matches!(
        decode(&changed, &result),
        Err(TypeScriptProgramError::Source)
    ));
    let mut changed = request;
    changed.sources[1].text = TYPE_CONSUMER.replacen("Label, type", "Label as   ", 1);
    assert!(matches!(
        decode(&changed, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn export_equals_named_types_require_same_program_provider_assignment_and_trace() {
    let (request, result) = named_type_fixture();
    let mut missing_assignment = result.clone();
    missing_assignment.programs[0].export_equals_bindings = None;
    assert!(matches!(
        decode(&request, &missing_assignment),
        Err(TypeScriptProgramError::Identity)
    ));

    let mut mixed_module = result.clone();
    mixed_module.programs[0].imports[0]
        .symbol_declaration_files
        .push(TYPE_IMPORTER.to_owned());
    assert!(matches!(
        decode(&request, &mixed_module),
        Err(TypeScriptProgramError::Source)
    ));

    let mut mixed_lookup = result.clone();
    mixed_lookup.programs[0].imports[0].lookup_end = 4;
    assert!(matches!(
        decode(&request, &mixed_lookup),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut no_read = result.clone();
    no_read.lookups[1].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &no_read),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut stale_member = result;
    stale_member.programs[0].source_files[1].content_hash = "changed".to_owned();
    assert!(matches!(
        decode(&request, &stale_member),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn export_equals_named_type_packets_refuse_unknown_fields_null_and_excess_rows() {
    let (mut request, mut result) = named_type_fixture();
    let mut raw = serde_json::to_value(&result).unwrap();
    raw["programs"][0]["export_equals_named_type_bindings"][0]["native_symbol_id"] =
        json!("forged");
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&raw).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    raw["programs"][0]["export_equals_named_type_bindings"] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&raw).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let rows = result.programs[0]
        .export_equals_named_type_bindings
        .as_mut()
        .unwrap();
    rows.resize(4097, rows[0].clone());
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
}

fn constructor_alias_fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    const CONSUMER: &str = "/* λ🧭 */ const value = new PublicKit(/* arg */ 1);";
    const ALIAS: &str = "export /* global */ as namespace PublicKit;";
    let (mut request, mut result) = fixture();
    request.sources[1].text = CONSUMER.to_owned();
    let provider = &mut request.sources[2].text;
    provider.push('\n');
    provider.push_str(ALIAS);
    result.programs[0].umd_constructor_alias_bindings =
        Some(vec![TypeScriptProgramUmdConstructorAliasBinding {
            source: "/__rootlight_project__/src/main.ts".to_owned(),
            construction: range(CONSUMER, "new PublicKit(/* arg */ 1)"),
            callee: range(CONSUMER, "PublicKit"),
            name: "PublicKit".to_owned(),
            target: TypeScriptProgramUmdConstructorAliasTarget {
                path: PATH.to_owned(),
                declaration: range(provider, ALIAS),
                name: range(provider, "PublicKit"),
            },
        }]);
    (request, result)
}

#[test]
fn constructor_alias_packets_require_direct_written_names() {
    let (mut request, mut result) = constructor_alias_fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let mut omitted = result.clone();
    omitted.programs[0].umd_constructor_alias_bindings = None;
    assert_eq!(decode(&request, &omitted).unwrap(), omitted);

    let source = "/* λ🧭 */ const value = new PublicKit.member(1);";
    request.sources[1].text = source.to_owned();
    let binding = result.programs[0]
        .umd_constructor_alias_bindings
        .as_mut()
        .unwrap()
        .first_mut()
        .unwrap();
    binding.construction = range(source, "new PublicKit.member(1)");
    binding.callee = range(source, "PublicKit");
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn constructor_alias_packets_require_current_body_reads_and_export_value() {
    let (request, result) = constructor_alias_fixture();
    let mut without_assignment = result.clone();
    without_assignment.programs[0].export_equals_bindings = None;
    assert!(matches!(
        decode(&request, &without_assignment),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut unobserved_consumer = result.clone();
    unobserved_consumer.lookups[1].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &unobserved_consumer),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut duplicate = result;
    let bindings = duplicate.programs[0]
        .umd_constructor_alias_bindings
        .as_mut()
        .unwrap();
    bindings.push(bindings[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
}
