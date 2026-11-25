use super::*;
use serde_json::{Value, json};

#[test]
fn project_type_reference_requires_physical_names_complete_sets_and_every_program() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/typescript-augmented-reexport.json"
    ))
    .unwrap();
    let request: TypeScriptProgramRequest =
        serde_json::from_value(fixture["request"].clone()).unwrap();
    let decode = |input: &TypeScriptProgramRequest, value: &Value| {
        decode_typescript_program_result(
            input,
            &serde_json::to_vec(value).unwrap(),
            &Cancellation::new(),
        )
    };
    let mut packet = fixture["original"].clone();
    let accepted = decode(&request, &packet).unwrap();
    let uses = &accepted.programs[0]
        .project_type_references
        .as_ref()
        .unwrap()
        .uses;
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].targets.len(), 2);
    for mutation in 0..7 {
        let mut damaged = packet.clone();
        let tab = &mut damaged["programs"][0]["project_type_references"];
        match mutation {
            0 => tab["uses"][0]["targets"] = json!([0, 0]),
            1 => tab["uses"][0]["targets"] = json!([2]),
            2 => tab["uses"][0]["site"]["end"] = json!(4),
            3 => tab["declarations"][0]["spelling"] = json!("wrong"),
            4 => tab["declarations"][0]["path"] = json!("/__rootlight_tool__/lib/lib.d.ts"),
            5 => tab["uses"][0]["targets"] = json!([0]),
            _ => tab["declarations"][0]["full"]["end"] = json!(1),
        }
        assert!(decode(&request, &damaged).is_err(), "mutation {mutation}");
    }
    let mut request = request;
    request.limits.max_programs = 2;
    let mut next = request.profiles[0].clone();
    next.id = "other".into();
    request.profiles.push(next);
    let mut second = packet["programs"][0].clone();
    second["id"] = json!("other");
    let lookups = packet["lookups"].as_array().unwrap().clone();
    let shift = lookups.len() as u64;
    for field in ["lookup_start", "lookup_end", "configuration_lookup_end"] {
        second[field] = json!(second[field].as_u64().unwrap() + shift);
    }
    for import in second["imports"].as_array_mut().unwrap() {
        for field in ["lookup_start", "lookup_end"] {
            import[field] = json!(import[field].as_u64().unwrap() + shift);
        }
    }
    packet["lookups"].as_array_mut().unwrap().extend(lookups);
    packet["programs"].as_array_mut().unwrap().push(second);
    decode(&request, &packet).expect("both program views have the same complete set");
    let second = &mut packet["programs"][1]["project_type_references"];
    second["declarations"].as_array_mut().unwrap().pop();
    second["uses"][0]["targets"] = json!([0]);
    assert!(decode(&request, &packet).is_err());
    packet["programs"][1]
        .as_object_mut()
        .unwrap()
        .remove("project_type_references");
    assert!(decode(&request, &packet).is_err());
}
