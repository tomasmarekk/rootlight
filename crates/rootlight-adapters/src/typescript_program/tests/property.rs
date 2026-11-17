//! Property packets correlate decoded byte ranges with actual Program members.
//! Correlation accepts legacy absence but cannot promote a signature into a call.

use super::*;
fn range(text: &str, part: &str) -> TypeScriptProgramRange {
    let start = text.find(part).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + part.len(),
    }
}
fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    let source = "// λ😀\ndeclare const factory: Factory; factory.build(1);";
    let target = "interface Factory { build: (value: number) => number; [key: string]: any }";
    request.sources[1].text = source.to_owned();
    request.sources[2].text = target.to_owned();
    let program = &mut result.programs[0];
    program.imports.clear();
    program
        .effective_options
        .insert("noEmit".to_owned(), json!(true));
    let access = range(source, "factory.build");
    let receiver = TypeScriptProgramRange {
        start: access.start,
        end: access.start + 7,
    };
    program.property_bindings = Some(vec![TypeScriptProgramPropertyBinding {
        source: "/__rootlight_project__/src/main.ts".to_owned(),
        access,
        receiver,
        member: TypeScriptProgramRange {
            start: access.start + 8,
            end: access.end,
        },
        name: "build".to_owned(),
        kind: TypeScriptProgramPropertyKind::PropertySignature,
        target: TypeScriptProgramPropertyTarget {
            path: "/__rootlight_project__/src/value.ts".to_owned(),
            declaration: range(target, "build: (value: number) => number"),
            name: range(target, "build"),
        },
    }]);
    (request, result)
}
#[test]
fn property_packets_preserve_utf8_member_offsets_and_optional_legacy_absence() {
    let (request, result) = fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let row = &result.programs[0].property_bindings.as_ref().unwrap()[0];
    assert_ne!(
        row.member.start,
        request.sources[1].text[..row.member.start]
            .encode_utf16()
            .count()
    );
    let mut absent = result;
    absent.programs[0].property_bindings = None;
    assert_eq!(
        decode(&request, &absent).unwrap().programs[0].property_bindings,
        None
    );
}
#[test]
fn property_packets_refuse_duplicate_foreign_or_changed_source_observations() {
    let (request, result) = fixture();
    for mutate in [
        |row: &mut TypeScriptProgramPropertyBinding| row.member.start += 1,
        |row: &mut TypeScriptProgramPropertyBinding| row.receiver.end = row.member.end,
        |row: &mut TypeScriptProgramPropertyBinding| row.target.name.end += 1,
        |row: &mut TypeScriptProgramPropertyBinding| row.name = "other".to_owned(),
        |row: &mut TypeScriptProgramPropertyBinding| {
            row.target.path = "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned()
        },
        |row: &mut TypeScriptProgramPropertyBinding| row.target.declaration = row.target.name,
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].property_bindings.as_mut().unwrap()[0]);
        assert!(decode(&request, &changed).is_err());
    }
    let mut duplicate = result.clone();
    let row = duplicate.programs[0].property_bindings.as_ref().unwrap()[0].clone();
    duplicate.programs[0]
        .property_bindings
        .as_mut()
        .unwrap()
        .push(row);
    assert!(decode(&request, &duplicate).is_err());
    let mut wrong_kind = serde_json::to_value(&result).unwrap();
    wrong_kind["programs"][0]["property_bindings"][0]["kind"] = json!("method");
    assert!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&wrong_kind).unwrap(),
            &Cancellation::new()
        )
        .is_err()
    );
}
