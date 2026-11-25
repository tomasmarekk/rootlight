//! Refuse partial declaration sets and forged physical or augmentation ownership.
#[test]
fn augmented_reexport_requires_distinct_complete_declarations() {
    use super::*;
    use serde_json::{Value, json};
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/typescript-augmented-reexport.json"
    ))
    .unwrap();
    let request = serde_json::from_value(fixture["request"].clone()).unwrap();
    let run = |packet: &Value| {
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(packet).unwrap(),
            &rootlight_cancel::Cancellation::new(),
        )
    };
    run(&fixture["original"]).unwrap();
    for mutation in 0..5 {
        let mut packet = fixture["original"].clone();
        let w = &mut packet["programs"][0]["explicit_augmented_interface_reexports"][0];
        match mutation {
            0 => {
                w["declarations"].as_array_mut().unwrap().pop();
            }
            1 => {
                w["declarations"][0]["augmentation"]["literal"]["start"] = json!(0);
            }
            2 => {
                w["barrel"]["public"]["end"] = json!(0);
            }
            3 => {
                w["physical_module"] = w["barrel"]["path"].clone();
            }
            _ => {
                w["declarations"][0]["path"] = w["declarations"][1]["path"].clone();
            }
        }
        assert!(
            run(&packet).is_err(),
            "accepted mutated declaration {mutation}"
        );
    }
}
