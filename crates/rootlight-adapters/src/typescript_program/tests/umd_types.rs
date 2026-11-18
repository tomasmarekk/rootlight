//! UMD packet controls bind qualified TypeUse ranges to their Program bodies.
//! The fixture authenticates each selected config and each project source read.

use super::*;

const CONSUMER_PATH: &str = "/__rootlight_project__/src/main.ts";
const PROVIDER_PATH: &str = "/__rootlight_project__/src/value.d.ts";
const CONSUMER: &str =
    "/* λ🧭 */\nexport {};\ntype Seen = PublicKit /* left */ . // right\n Result;";
const NAMESPACE: &str = "declare namespace Kit { export type Result = \"ok\"; }";
const DEFINITION: &str = "export type Result = \"ok\";";
const ASSIGNMENT: &str = "export = Kit;";
const GLOBAL: &str = "export as namespace PublicKit;";
const PROVIDER: &str = "declare namespace Kit { export type Result = \"ok\"; }\n\
    declare class Kit {}\nexport = Kit;\nexport as namespace PublicKit;";

fn range(text: &str, part: &str) -> TypeScriptProgramRange {
    let start = text.find(part).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + part.len(),
    }
}

fn declaration(text: &str, statement: &str, identifier: &str) -> serde_json::Value {
    let declaration = range(text, statement);
    let name = range(statement, identifier);
    json!({
        "declaration": declaration,
        "name": { "start": declaration.start + name.start, "end": declaration.start + name.end },
    })
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    request.sources[0].text = "{\"files\":[\"src/main.ts\",\"src/value.d.ts\"]}".to_owned();
    request.sources[1].text = CONSUMER.to_owned();
    request.sources[2].text = PROVIDER.to_owned();
    request.sources[2].path = "src/value.d.ts".to_owned();
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    result.lookups[2].path = PROVIDER_PATH.to_owned();
    let program = &mut result.programs[0];
    program.imports.clear();
    program.root_files.push(PROVIDER_PATH.to_owned());
    program.source_files[1].path = PROVIDER_PATH.to_owned();
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    let qualifier = range(CONSUMER, "PublicKit");
    let member = range(CONSUMER, "Result");
    let mut target = declaration(PROVIDER, DEFINITION, "Result");
    target["path"] = json!(PROVIDER_PATH);
    let row = json!({
        "source": CONSUMER_PATH,
        "qualified": { "start": qualifier.start, "end": member.end },
        "qualifier": qualifier,
        "member": member,
        "name": "Result",
        "target": target,
        "namespace": declaration(PROVIDER, NAMESPACE, "Kit"),
        "export_assignment": declaration(PROVIDER, ASSIGNMENT, "Kit"),
        "global_alias": declaration(PROVIDER, GLOBAL, "PublicKit"),
    });
    program.umd_type_bindings = Some(vec![serde_json::from_value(row).unwrap()]);
    (request, result)
}

#[test]
fn umd_packets_accept_current_json_and_older_absence() {
    let (request, result) = fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let binding = &result.programs[0].umd_type_bindings.as_ref().unwrap()[0];
    assert_ne!(
        binding.member.start,
        CONSUMER[..binding.member.start].encode_utf16().count()
    );
    let mut prior = result;
    prior.programs[0].umd_type_bindings = None;
    let encoded = serde_json::to_value(&prior).unwrap();
    assert!(
        !encoded["programs"][0]
            .as_object()
            .unwrap()
            .contains_key("umd_type_bindings")
    );
    assert_eq!(decode(&request, &prior).unwrap(), prior);
}

#[test]
fn umd_packets_require_agreeing_raw_names_and_disjoint_provider_witnesses() {
    let (request, result) = fixture();
    for mutate in [
        |row: &mut TypeScriptProgramUmdTypeBinding| row.qualifier.start = 4,
        |row: &mut TypeScriptProgramUmdTypeBinding| row.qualified.end += 1,
        |row: &mut TypeScriptProgramUmdTypeBinding| row.member.start += 1,
        |row: &mut TypeScriptProgramUmdTypeBinding| row.name = "Other".to_owned(),
        |row: &mut TypeScriptProgramUmdTypeBinding| row.target.name = row.namespace.name,
        |row: &mut TypeScriptProgramUmdTypeBinding| {
            row.namespace.declaration.end = row.target.declaration.end
        },
        |row: &mut TypeScriptProgramUmdTypeBinding| {
            row.export_assignment.name = row.global_alias.name
        },
        |row: &mut TypeScriptProgramUmdTypeBinding| {
            row.global_alias.declaration.start = row.namespace.declaration.start
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].umd_type_bindings.as_mut().unwrap()[0]);
        assert!(decode(&request, &changed).is_err());
    }
    for separator in ["?", "..", "/**/", ". // unfinished", ". /* unfinished"] {
        let mut changed = request.clone();
        let mut response = result.clone();
        let row = &mut response.programs[0].umd_type_bindings.as_mut().unwrap()[0];
        let text = &mut changed.sources[1].text;
        text.replace_range(row.qualifier.end..row.member.start, separator);
        row.member = range(text, "Result");
        row.qualified.end = row.member.end;
        assert!(matches!(
            decode(&changed, &response),
            Err(TypeScriptProgramError::Source)
        ));
    }
}

#[test]
fn umd_packets_require_members_and_positive_reads_in_the_selected_program() {
    let (request, result) = fixture();
    let mut removed = result.clone();
    removed.programs[0]
        .root_files
        .retain(|path| path != PROVIDER_PATH);
    removed.programs[0]
        .source_files
        .retain(|member| member.path != PROVIDER_PATH);
    assert!(matches!(
        decode(&request, &removed),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut foreign = result.clone();
    foreign.programs[0].umd_type_bindings.as_mut().unwrap()[0]
        .target
        .path = "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned();
    assert!(matches!(
        decode(&request, &foreign),
        Err(TypeScriptProgramError::Source)
    ));
    for missing_read in 0..=2 {
        let mut changed = result.clone();
        changed.lookups[missing_read].operation = TypeScriptProgramLookupOperation::FileExists;
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut borrowed_config_read = result.clone();
    borrowed_config_read.programs[0].configuration_lookup_end = Some(0);
    assert!(matches!(
        decode(&request, &borrowed_config_read),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut wrong_hash = result;
    wrong_hash.programs[0].source_files[1].content_hash = "other-content".to_owned();
    assert!(matches!(
        decode(&request, &wrong_hash),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn umd_interned_packets_cannot_borrow_source_reads_from_another_program() {
    let (mut request, mut result) = fixture();
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    let mut profile = request.profiles[0].clone();
    profile.id = "second".to_owned();
    request.profiles.push(profile);
    let dictionary = serde_json::to_value(&result.lookups).unwrap();
    let first_end = result.lookups.len();
    result.lookups.extend_from_within(..);
    let mut second = result.programs[0].clone();
    second.id = "second".to_owned();
    second.lookup_start = first_end;
    second.configuration_lookup_end = Some(first_end + 1);
    second.lookup_end = result.lookups.len();
    result.programs.push(second);
    let mut packet = serde_json::to_value(&result).unwrap();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = dictionary;
    packet["lookups"] = json!([0, 1, 2, 3, 0, 1, 2, 3]);
    assert_eq!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        )
        .unwrap(),
        result
    );
    packet["lookups"][6] = json!(1);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Lookup)
    ));
}

#[test]
fn umd_packets_refuse_repeated_sites_unknown_fields_and_excess_rows() {
    let (mut request, result) = fixture();
    let mut malformed_json = serde_json::to_value(&result).unwrap();
    malformed_json["programs"][0]["umd_type_bindings"][0]["global_alias"]["path"] =
        json!(CONSUMER_PATH);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&malformed_json).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    let mut duplicate = result;
    let rows = duplicate.programs[0].umd_type_bindings.as_mut().unwrap();
    rows.push(rows[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let rows = duplicate.programs[0].umd_type_bindings.as_mut().unwrap();
    rows.resize(4097, rows[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Limit)
    ));
}
