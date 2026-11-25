//! Direct Class construction transport keeps its own written import and target.
//! These tests exercise packet admission, which precedes native call resolution.

use super::*;

const FIELD: &str = "direct_imported_class_constructions";
const MAIN: &str = "/__rootlight_project__/src/main.ts";
const PROVIDER: &str = "/__rootlight_project__/src/value.ts";
const CLASS: &str = "export default class Box { constructor(size: number) {} }";

fn class_fixture(
    clause: &str,
    imported: Option<&str>,
    provider: &str,
) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let main = format!("/*ÃƒÂ°Ã…Â¸Ã‹Å“Ã¢â€šÂ¬*/ import {clause} from './value';\nnew Box(1);");
    let range = |text: &str, written: &str| {
        let start = text.find(written).unwrap();
        TypeScriptProgramRange {
            start,
            end: start + written.len(),
        }
    };
    request.sources[1].text.clone_from(&main);
    request.sources[2].text = provider.to_owned();
    let constructor = provider
        .split_once('{')
        .unwrap()
        .1
        .trim()
        .strip_suffix('}')
        .unwrap()
        .trim_end();
    let declaration = TypeScriptProgramRange {
        start: 0,
        end: provider.len(),
    };
    let statement = range(&main, &format!("import {clause} from './value';"));
    let literal = range(&main, "'./value'");
    let construction = range(&main, "new Box(1)");
    let callee = TypeScriptProgramRange {
        start: construction.start + 4,
        end: construction.start + 7,
    };
    let program = &mut result.programs[0];
    let import = &mut program.imports[0];
    import.statement_start = statement.start;
    import.statement_end = statement.end;
    import.literal_start = literal.start;
    import.literal_end = literal.end;
    import.compiler_import = Some(true);
    import.side_effect_only = Some(false);
    import.lookup_end = 3;
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    program.direct_imported_class_constructions =
        Some(vec![TypeScriptProgramDirectImportedClassConstruction {
            source: MAIN.to_owned(),
            construction,
            callee,
            import: TypeScriptProgramDirectClassImport {
                statement,
                module_literal: literal,
                local: range(&main, "Box"),
                imported: imported.map(|name| range(&main, name)),
            },
            reexports: Vec::new(),
            target: TypeScriptProgramDirectClassTarget {
                path: PROVIDER.to_owned(),
                declaration,
                name: range(
                    provider,
                    if imported == Some("Other") {
                        "Other"
                    } else {
                        "Box"
                    },
                ),
                constructor: range(provider, constructor),
                body: range(provider, "{}"),
            },
        }]);
    result.lookups[3] = TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::ReadFile,
        ..result.lookups[2].clone()
    };
    (request, result)
}

fn witnesses(
    result: &mut TypeScriptProgramResult,
) -> &mut Vec<TypeScriptProgramDirectImportedClassConstruction> {
    result.programs[0]
        .direct_imported_class_constructions
        .as_mut()
        .unwrap()
}

#[test]
fn direct_imported_class_wire_accepts_written_forms_and_optional_absence() {
    for (clause, imported, text) in [
        ("Box", None, CLASS),
        ("Box, * as ns", None, CLASS),
        ("Box, { type S, Other as Renamed }", None, CLASS),
        (
            "{ /* exported */ Other as Box, type S, }",
            Some("Other"),
            "export class Other { constructor(size: number) {} }",
        ),
        ("{ default as Box }", Some("default"), CLASS),
        (
            "{ Box }",
            Some("Box"),
            "export class Box { constructor(size: number) {} }",
        ),
        (
            "Box",
            None,
            "export default class Box { \"c\\u006fnstructor\"(size: number) {} }",
        ),
    ] {
        let (request, expected) = class_fixture(clause, imported, text);
        assert_eq!(decode(&request, &expected).unwrap(), expected, "{clause}");
    }
    let (request, mut result) = class_fixture("Box", None, CLASS);
    let mut encoded = serde_json::to_value(&result).unwrap();
    encoded["programs"][0][FIELD][0]["import"]["imported"] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&encoded).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    encoded = serde_json::to_value(&result).unwrap();
    encoded["programs"][0][FIELD][0]["target"]["foreign"] = json!(true);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&encoded).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    result.programs[0].direct_imported_class_constructions = None;
    assert!(
        serde_json::to_value(&result).unwrap()["programs"][0]
            .get(FIELD)
            .is_none()
    );
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[0].direct_imported_class_constructions = Some(Vec::new());
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn direct_imported_class_wire_refuses_type_only_stale_or_unadmitted_evidence() {
    for clause in ["type Box", "{ type default as Box }"] {
        let (request, result) =
            class_fixture(clause, clause.starts_with('{').then_some("default"), CLASS);
        assert!(
            matches!(
                decode(&request, &result),
                Err(TypeScriptProgramError::Source)
            ),
            "{clause}"
        );
    }
    let (request, result) = class_fixture("Box", None, CLASS);
    let mut stale = result.clone();
    let site = &mut witnesses(&mut stale)[0];
    site.import.local = site.callee;
    assert!(matches!(
        decode(&request, &stale),
        Err(TypeScriptProgramError::Source)
    ));
    let mut fabricated = result.clone();
    let site = &mut witnesses(&mut fabricated)[0];
    site.target.body = site.target.constructor;
    assert!(matches!(
        decode(&request, &fabricated),
        Err(TypeScriptProgramError::Source)
    ));
    let mut missing_provider_read = result.clone();
    missing_provider_read.lookups[3].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &missing_provider_read),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut outside = result.clone();
    outside.programs[0].imports[0].lookup_end = 4;
    outside.lookups[3] = fixture().1.lookups[3].clone();
    assert!(matches!(
        decode(&request, &outside),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut duplicate = result;
    let duplicate_site = witnesses(&mut duplicate)[0].clone();
    witnesses(&mut duplicate).push(duplicate_site);
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn direct_imported_class_wire_requires_every_applicable_program_vote() {
    let (mut request, mut result) = class_fixture("Box", None, CLASS);
    let mut second = request.profiles[0].clone();
    second.id = "second".to_owned();
    request.profiles.push(second);
    let mut program = result.programs[0].clone();
    program.id = "second".to_owned();
    let offset = result.lookups.len();
    program.lookup_start += offset;
    program.lookup_end += offset;
    program.configuration_lookup_end = program.configuration_lookup_end.map(|end| end + offset);
    program.imports[0].lookup_start += offset;
    program.imports[0].lookup_end += offset;
    result.lookups.extend(result.lookups.clone());
    result.programs.push(program);
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[1].direct_imported_class_constructions = None;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
    result.programs[0].direct_imported_class_constructions = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn reexported_constructor_rejects_stale_transit_names_and_paths() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/typescript-constructor-reexports.json"
    ))
    .unwrap();
    let request: TypeScriptProgramRequest =
        serde_json::from_value(fixture["request"].clone()).unwrap();
    let validate = |result: &serde_json::Value| {
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(result).unwrap(),
            &Cancellation::new(),
        )
    };
    let original = &fixture["original"];
    assert!(validate(original).is_ok());
    for mutation in 0..5 {
        let mut broken = original.clone();
        let hops = broken["programs"][0]["direct_imported_class_constructions"][0]["reexports"]
            .as_array_mut()
            .unwrap();
        match mutation {
            0 => hops[0]["path"] = serde_json::json!("/__rootlight_project__/forward.ts"),
            1 => hops[0]["public"]["start"] = serde_json::json!(0),
            2 => hops[0]["remote"]["end"] = serde_json::json!(0),
            3 => hops.swap(0, 1),
            _ => hops.clear(),
        }
        assert!(validate(&broken).is_err());
    }
}
