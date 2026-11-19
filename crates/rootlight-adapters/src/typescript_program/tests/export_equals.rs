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
