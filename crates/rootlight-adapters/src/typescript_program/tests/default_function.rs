//! Refusal controls for the written default-function packet family.

use super::*;

const FIELD: &str = "default_function_constructions";
const CONSUMER: &str = "/__rootlight_project__/src/main.ts";
const PROVIDER: &str = "/__rootlight_project__/src/value.ts";

fn span(text: &str, token: &str) -> TypeScriptProgramRange {
    let start = text.find(token).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + token.len(),
    }
}

fn fixture_with(
    clause: &str,
    declaration: &str,
    expression: &str,
    wrappers: Vec<TypeScriptProgramDefaultFunctionWrapper>,
) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let names = format!("import {clause} from './value';");
    let consumer = format!("/*😀*/ {names}\nnew Box(1);");
    let assignment = format!("export default {expression};");
    let provider = format!("{declaration}\n{assignment}");
    request.sources[1].text.clone_from(&consumer);
    request.sources[2].text.clone_from(&provider);
    let site = span(&consumer, "new Box(1)");
    let expression_span = span(&provider, &assignment);
    let statement = span(&consumer, &names);
    let module_literal = span(&consumer, "'./value'");
    let definition = span(&provider, "Box");
    let mut operand = span(&provider[expression_span.start..], "Box");
    operand.start += expression_span.start;
    operand.end += expression_span.start;
    let expression = TypeScriptProgramRange {
        start: expression_span.start + "export default ".len(),
        end: expression_span.end - 1,
    };
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    let import = &mut program.imports[0];
    import.statement_start = statement.start;
    import.statement_end = statement.end;
    import.literal_start = module_literal.start;
    import.literal_end = module_literal.end;
    import.compiler_import = Some(true);
    import.side_effect_only = Some(false);
    import.lookup_end = 3;
    result.lookups[3] = TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::ReadFile,
        ..result.lookups[2].clone()
    };
    let body = TypeScriptProgramRange {
        start: provider.find('{').unwrap(),
        end: declaration.len(),
    };
    program.default_function_constructions = Some(TypeScriptProgramDefaultFunctionConstructions {
        routes: vec![TypeScriptProgramDefaultFunctionRoute {
            hops: vec![TypeScriptProgramDefaultFunctionHop {
                path: PROVIDER.to_owned(),
                assignment: expression_span,
                expression,
                operand,
                name: "Box".to_owned(),
                wrappers,
                import: None,
                target: None,
            }],
            target: TypeScriptProgramDefaultFunctionTarget {
                path: PROVIDER.to_owned(),
                declaration: TypeScriptProgramRange {
                    start: 0,
                    end: declaration.len(),
                },
                definition,
                body,
                name: "Box".to_owned(),
            },
        }],
        sites: vec![TypeScriptProgramDefaultFunctionSite {
            source: CONSUMER.to_owned(),
            construction: site,
            callee: TypeScriptProgramRange {
                start: site.start + 4,
                end: site.start + 7,
            },
            import: TypeScriptProgramDefaultFunctionImport {
                statement,
                module_literal,
                local: span(&consumer, "Box"),
            },
            route: 0,
        }],
    });
    (request, result)
}

fn normal() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    use TypeScriptProgramDefaultFunctionWrapper::{AsExpression, ParenthesizedExpression};
    fixture_with(
        "Box, { type Other, Child as C }",
        "function Box() { if (true) {} }",
        "(Box as unknown as Ctor)",
        vec![ParenthesizedExpression, AsExpression, AsExpression],
    )
}

fn packet(
    result: &mut TypeScriptProgramResult,
) -> &mut TypeScriptProgramDefaultFunctionConstructions {
    result.programs[0]
        .default_function_constructions
        .as_mut()
        .unwrap()
}

#[test]
fn keeps_old_packets_and_accepts_strict_current_wrapper_forms() {
    use TypeScriptProgramDefaultFunctionWrapper::{
        AsExpression, NonNullExpression, ParenthesizedExpression, SatisfiesExpression,
        TypeAssertionExpression,
    };
    let (request, expected) = normal();
    assert_eq!(decode(&request, &expected).unwrap(), expected);
    for (source, wrappers) in [
        ("Box", vec![]),
        ("Box!", vec![NonNullExpression]),
        ("<Ctor>Box", vec![TypeAssertionExpression]),
        (
            "(Box satisfies Scope.Ctor)",
            vec![ParenthesizedExpression, SatisfiesExpression],
        ),
        ("Box as Scope.Ctor<string & unknown>", vec![AsExpression]),
    ] {
        let (request, result) = fixture_with(
            "Box",
            "export function Box() { return { value: '}' }; }",
            source,
            wrappers,
        );
        assert_eq!(decode(&request, &result).unwrap(), result, "{source}");
    }
    let mut absent = expected;
    absent.programs[0].default_function_constructions = None;
    assert_eq!(decode(&request, &absent).unwrap(), absent);
    let mut malformed = serde_json::to_value(&absent).unwrap();
    malformed["programs"][0][FIELD] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&malformed).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    let (_, record) = normal();
    let mut malformed = serde_json::to_value(&record).unwrap();
    malformed["programs"][0][FIELD]["routes"][0]["hops"][0]["unexpected"] = json!(true);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&malformed).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
}

#[test]
fn refuses_forged_source_identity_geometry_and_import_types() {
    let (request, valid) = normal();
    let mut wrong_body = valid.clone();
    let inner = span(&request.sources[2].text, "{}");
    packet(&mut wrong_body).routes[0].target.body.start = inner.start;
    assert!(matches!(
        decode(&request, &wrong_body),
        Err(TypeScriptProgramError::Source)
    ));

    let mut wrong_wrappers = valid.clone();
    packet(&mut wrong_wrappers).routes[0].hops[0]
        .wrappers
        .remove(1);
    assert!(matches!(
        decode(&request, &wrong_wrappers),
        Err(TypeScriptProgramError::Source)
    ));

    let mut wrong_route = valid.clone();
    packet(&mut wrong_route).sites[0].route = 1;
    assert!(matches!(
        decode(&request, &wrong_route),
        Err(TypeScriptProgramError::Identity)
    ));

    let mut wrong_last = valid.clone();
    packet(&mut wrong_last).routes[0].target.path = CONSUMER.to_owned();
    assert!(matches!(
        decode(&request, &wrong_last),
        Err(TypeScriptProgramError::Identity)
    ));

    let (request, type_only) = fixture_with("type Box", "function Box() {}", "Box", vec![]);
    assert!(matches!(
        decode(&request, &type_only),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn refuses_missing_current_source_bytes_or_unadmitted_program_lookups() {
    let (request, valid) = normal();
    let mut missing_provider = valid.clone();
    missing_provider.lookups[3].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &missing_provider),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut unknown = valid.clone();
    unknown.lookups.push(fixture().1.lookups.pop().unwrap());
    unknown.programs[0].lookup_end += 1;
    assert!(matches!(
        decode(&request, &unknown),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut stale = valid;
    stale.programs[0].source_files[1].file_id = Some("stale-provider".to_owned());
    assert!(matches!(
        decode(&request, &stale),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn requires_every_applicable_program_to_vote() {
    let (mut request, mut valid) = normal();
    let mut profile = request.profiles[0].clone();
    profile.id = "second".to_owned();
    request.profiles.push(profile);
    let mut second = valid.programs[0].clone();
    second.id = "second".to_owned();
    let offset = valid.lookups.len();
    second.lookup_start += offset;
    second.lookup_end += offset;
    second.configuration_lookup_end = second.configuration_lookup_end.map(|end| end + offset);
    for import in &mut second.imports {
        import.lookup_start += offset;
        import.lookup_end += offset;
    }
    valid.lookups.extend_from_within(..);
    valid.programs.push(second);
    assert_eq!(decode(&request, &valid).unwrap(), valid);
    valid.programs[1].default_function_constructions = None;
    assert!(matches!(
        decode(&request, &valid),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn rejects_more_than_the_total_site_bound_and_cancels_cooperatively() {
    let (mut request, mut result) = normal();
    request.limits.max_output_bytes = 16 * 1024 * 1024;
    let duplicate = packet(&mut result).sites[0].clone();
    packet(&mut result).sites.resize(4097, duplicate);
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&result).unwrap(),
            &cancellation
        ),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}
