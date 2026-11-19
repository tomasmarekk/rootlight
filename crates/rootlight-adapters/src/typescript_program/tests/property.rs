//! Property packets correlate decoded byte ranges with actual Program members.
//! Correlation accepts legacy absence and requires current read witnesses for Class properties.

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

#[test]
fn parameter_property_packets_require_distinct_current_member_and_parameter_ranges() {
    let (mut request, mut result) = fixture();
    request.sources[1]
        .text
        .push_str(" declare const holder: Holder; holder.build;");
    request.sources[2]
        .text
        .push_str(" class Holder { constructor(public readonly build: number = 1) {} }");
    let access = range(&request.sources[1].text, "holder.build");
    let declaration = range(
        &request.sources[2].text,
        "public readonly build: number = 1",
    );
    let declaration_name = declaration.start + "public readonly ".len();
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program
        .property_bindings
        .as_mut()
        .unwrap()
        .push(TypeScriptProgramPropertyBinding {
            source: "/__rootlight_project__/src/main.ts".to_owned(),
            access,
            receiver: TypeScriptProgramRange {
                start: access.start,
                end: access.start + "holder".len(),
            },
            member: TypeScriptProgramRange {
                start: access.end - "build".len(),
                end: access.end,
            },
            name: "build".to_owned(),
            kind: TypeScriptProgramPropertyKind::ParameterProperty,
            target: TypeScriptProgramPropertyTarget {
                path: "/__rootlight_project__/src/value.ts".to_owned(),
                declaration,
                name: TypeScriptProgramRange {
                    start: declaration_name,
                    end: declaration_name + "build".len(),
                },
            },
        });
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;

    let decoded = decode(&request, &result).unwrap();
    assert_eq!(decoded, result);
    let encoded = serde_json::to_value(&decoded).unwrap();
    let kinds = &encoded["programs"][0]["property_bindings"];
    assert_eq!(kinds[0]["kind"], json!("property_signature"));
    assert_eq!(kinds[1]["kind"], json!("parameter_property"));

    let mut wrong_declaration = result.clone();
    let rows = wrong_declaration.programs[0]
        .property_bindings
        .as_mut()
        .unwrap();
    rows[1].target = rows[0].target.clone();
    assert!(matches!(
        decode(&request, &wrong_declaration),
        Err(TypeScriptProgramError::Source)
    ));

    let mut shared_member = result.clone();
    let rows = shared_member.programs[0]
        .property_bindings
        .as_mut()
        .unwrap();
    rows[1].access = rows[0].access;
    rows[1].receiver = rows[0].receiver;
    rows[1].member = rows[0].member;
    rows[1].access.start -= 1;
    rows[1].receiver.start -= 1;
    assert!(matches!(
        decode(&request, &shared_member),
        Err(TypeScriptProgramError::Identity)
    ));

    let mut missing_configuration = result.clone();
    missing_configuration.programs[0].configuration_lookup_end = None;
    assert!(matches!(
        decode(&request, &missing_configuration),
        Err(TypeScriptProgramError::Lookup)
    ));

    result.lookups[2].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
    result.programs[0]
        .property_bindings
        .as_mut()
        .unwrap()
        .truncate(1);
    assert!(decode(&request, &result).is_ok());
}

#[test]
fn property_declaration_packets_require_current_same_file_this() {
    let (mut request, mut result) = fixture();
    let source = "// λ😀\nclass Meter { value = 1; get() { return this.value; } }";
    request.sources[1].text = source.to_owned();
    request.sources[2].text = source.replace("Meter", "Other");
    let access = range(source, "this.value");
    let path = "/__rootlight_project__/src/main.ts";
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program.property_bindings = Some(vec![TypeScriptProgramPropertyBinding {
        source: path.to_owned(),
        access,
        receiver: range(source, "this"),
        member: TypeScriptProgramRange {
            start: access.end - "value".len(),
            end: access.end,
        },
        name: "value".to_owned(),
        kind: TypeScriptProgramPropertyKind::PropertyDeclaration,
        target: TypeScriptProgramPropertyTarget {
            path: path.to_owned(),
            declaration: range(source, "value = 1"),
            name: range(source, "value"),
        },
    }]);
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;

    let decoded = decode(&request, &result).unwrap();
    assert_eq!(decoded, result);
    assert_eq!(
        serde_json::to_value(&decoded).unwrap()["programs"][0]["property_bindings"][0]["kind"],
        json!("property_declaration")
    );

    let mut wrong_receiver = request.clone();
    wrong_receiver.sources[1].text = source.replace("this.value", "that.value");
    assert!(matches!(
        decode(&wrong_receiver, &result),
        Err(TypeScriptProgramError::Source)
    ));

    let mut foreign_field = result.clone();
    foreign_field.programs[0]
        .property_bindings
        .as_mut()
        .unwrap()[0]
        .target
        .path = "/__rootlight_project__/src/value.ts".to_owned();
    assert!(matches!(
        decode(&request, &foreign_field),
        Err(TypeScriptProgramError::Source)
    ));

    result.lookups[1].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
}
