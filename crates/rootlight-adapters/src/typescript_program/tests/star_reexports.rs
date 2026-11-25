//! Corrupt one branch at a time in a compiler-generated, source-anchored packet.
use super::*;
use serde_json::{Value, json};

#[test]
fn wildcard_lookup_and_geometry_require_all_selected_branch_evidence() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/typescript-star-function-import.json"
    ))
    .unwrap();
    let request: TypeScriptProgramRequest =
        serde_json::from_value(fixture["request"].clone()).unwrap();
    let admitted = |packet: &Value| {
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(packet).unwrap(),
            &Cancellation::new(),
        )
        .is_ok()
    };
    assert!(admitted(&fixture["original"]));
    for change in 0..5 {
        let mut packet = fixture["original"].clone();
        let stars = &mut packet["programs"][0]["star_function_reexports"][0]["barrel"]["stars"];
        match change {
            0 => stars[1]["target"] = stars[0]["target"].clone(),
            1 => stars[2]["target"] = Value::Null,
            2 => stars[0]["module_literal"]["end"] = json!(0),
            3 => packet["programs"][0]["diagnostics"]
                .as_array_mut()
                .unwrap()
                .retain(|d| d["code"] != 2307),
            _ => {
                let probe = packet["lookups"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|r| r["path"] == "/__rootlight_project__/src/missing.tsx")
                    .unwrap();
                probe["path"] = json!("/__rootlight_project__/src/other.tsx");
            }
        }
        assert!(!admitted(&packet), "accepted invalid branch {change}");
    }
}
