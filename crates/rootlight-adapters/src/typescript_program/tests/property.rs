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
        alternatives: Vec::new(),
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
            assignment_owner: None,
            export_binding: None,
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
fn declared_member_packets_validate_optional_chain_and_keep_effect_rows_separate() {
    let (mut request, mut result) = fixture();
    request.sources[1].text = request.sources[1]
        .text
        .replace("factory.build", "factory?.build");
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    let mut row = program.property_bindings.take().unwrap().remove(0);
    row.access.end += 1;
    row.member.start += 1;
    row.member.end += 1;
    row.kind = TypeScriptProgramPropertyKind::MemberDeclaration;
    row.target.declaration = row.target.name;
    program.member_bindings = Some(vec![row]);
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut wrong = result.clone();
    let program = &mut wrong.programs[0];
    program.property_bindings = program.member_bindings.take();
    assert!(matches!(
        decode(&request, &wrong),
        Err(TypeScriptProgramError::Identity)
    ));

    result.lookups[2].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
}

#[test]
fn declared_member_packets_require_distinct_current_declarations_for_the_complete_set() {
    let (mut request, mut result) = fixture();
    let contract = &mut request.sources[2].text;
    contract.push_str(" interface Other { build: number }");
    let second = contract.rfind("build").unwrap();
    let name = TypeScriptProgramRange {
        start: second,
        end: second + 5,
    };
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    let mut row = program.property_bindings.take().unwrap().remove(0);
    row.kind = TypeScriptProgramPropertyKind::MemberDeclaration;
    row.target.declaration = row.target.name;
    row.alternatives.push(TypeScriptProgramPropertyTarget {
        assignment_owner: None,
        export_binding: None,
        path: row.target.path.clone(),
        declaration: name,
        name,
    });
    program.member_bindings = Some(vec![row.clone()]);
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut duplicate = result.clone();
    duplicate.programs[0].member_bindings.as_mut().unwrap()[0].alternatives[0] = row.target;
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));

    let mut foreign = result;
    foreign.programs[0].member_bindings.as_mut().unwrap()[0].alternatives[0].path =
        "/__rootlight_project__/src/missing.ts".to_owned();
    assert!(matches!(
        decode(&request, &foreign),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn computed_member_packets_retain_the_bracketed_definition_and_reject_effect_authority() {
    let (mut request, mut result) = fixture();
    let target = "const flag = 'build'; interface Factory { [flag]: (value: number) => number }";
    request.sources[2].text = target.to_owned();
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    let mut row = program.property_bindings.take().unwrap().remove(0);
    row.kind = TypeScriptProgramPropertyKind::ComputedMemberDeclaration;
    row.target.name = range(target, "[flag]");
    row.target.declaration = range(target, "[flag]: (value: number) => number");
    program.member_bindings = Some(vec![row]);
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut no_brackets = result.clone();
    let wrong = &mut no_brackets.programs[0].member_bindings.as_mut().unwrap()[0];
    wrong.target.name = range(target, "flag");
    assert!(matches!(
        decode(&request, &no_brackets),
        Err(TypeScriptProgramError::Source)
    ));

    let program = &mut result.programs[0];
    program.property_bindings = program.member_bindings.take();
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn callable_assignment_packet_requires_a_plain_assignment_with_the_written_owner() {
    let (mut request, mut result) = fixture();
    let target = "function factory() {} factory.build = 1;";
    request.sources[2].text = target.to_owned();
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    let mut row = program.property_bindings.take().unwrap().remove(0);
    row.kind = TypeScriptProgramPropertyKind::CallableAssignmentDeclaration;
    row.target.name = range(target, "build");
    row.target.declaration = range(target, "factory.build = 1");
    row.target.assignment_owner = Some(range(target, "factory"));
    program.member_bindings = Some(vec![row]);
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut wrong_owner = result.clone();
    let target = &mut wrong_owner.programs[0].member_bindings.as_mut().unwrap()[0].target;
    target.assignment_owner = Some(target.name);
    assert!(matches!(
        decode(&request, &wrong_owner),
        Err(TypeScriptProgramError::Source)
    ));

    request.sources[2].text = request.sources[2].text.replace(".build = 1", ".build > 1");
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn member_packet_validates_both_the_export_name_and_its_terminal_binding() {
    let (mut request, mut result) = fixture();
    let contract = &mut request.sources[2].text;
    contract.push_str(" const local = 1; export { local as build };");
    let name = contract.rfind("build").unwrap();
    let alias = TypeScriptProgramRange {
        start: name,
        end: name + 5,
    };
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    let mut row = program.property_bindings.take().unwrap().remove(0);
    row.kind = TypeScriptProgramPropertyKind::MemberDeclaration;
    row.target.declaration = row.target.name;
    row.alternatives.push(TypeScriptProgramPropertyTarget {
        path: row.target.path.clone(),
        declaration: alias,
        name: alias,
        assignment_owner: None,
        export_binding: Some(TypeScriptProgramPropertyExportBinding {
            path: row.target.path.clone(),
            name: range(contract, "local"),
        }),
    });
    program.member_bindings = Some(vec![row]);
    assert_eq!(decode(&request, &result).unwrap(), result);
    let terminal = result.programs[0].member_bindings.as_mut().unwrap()[0].alternatives[0]
        .export_binding
        .as_mut()
        .unwrap();
    terminal.path = "/__rootlight_project__/src/not-a-member.ts".to_owned();
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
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
            alternatives: Vec::new(),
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
                assignment_owner: None,
                export_binding: None,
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
        alternatives: Vec::new(),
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
            assignment_owner: None,
            export_binding: None,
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

fn instance_property_declaration_fixture(
    receiver: &str,
) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let source =
        format!("// λ😀\ndeclare const meter: Meter; declare const π: Meter; {receiver}.value;");
    let target = "declare class Meter { value: number; }";
    request.sources[1].text = source.clone();
    request.sources[2].text = target.to_owned();
    let access = range(&source, &format!("{receiver}.value"));
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program.property_bindings = Some(vec![TypeScriptProgramPropertyBinding {
        alternatives: Vec::new(),
        source: "/__rootlight_project__/src/main.ts".to_owned(),
        access,
        receiver: TypeScriptProgramRange {
            start: access.start,
            end: access.start + receiver.len(),
        },
        member: TypeScriptProgramRange {
            start: access.end - "value".len(),
            end: access.end,
        },
        name: "value".to_owned(),
        kind: TypeScriptProgramPropertyKind::InstancePropertyDeclaration,
        target: TypeScriptProgramPropertyTarget {
            assignment_owner: None,
            export_binding: None,
            path: "/__rootlight_project__/src/value.ts".to_owned(),
            declaration: range(target, "value: number"),
            name: range(target, "value"),
        },
    }]);
    result.lookups[2].operation = TypeScriptProgramLookupOperation::ReadFile;
    (request, result)
}

#[test]
fn instance_property_declaration_packets_require_an_unescaped_identifier_and_both_current_bodies() {
    for receiver in ["meter", "π"] {
        let (request, result) = instance_property_declaration_fixture(receiver);
        assert_eq!(decode(&request, &result).unwrap(), result);
        let encoded = serde_json::to_value(&result).unwrap();
        assert_eq!(
            encoded["programs"][0]["property_bindings"][0]["kind"],
            json!("instance_property_declaration")
        );
        for index in [1, 2] {
            let mut missing_body = result.clone();
            missing_body.lookups[index].operation = TypeScriptProgramLookupOperation::FileExists;
            assert!(matches!(
                decode(&request, &missing_body),
                Err(TypeScriptProgramError::Lookup)
            ));
        }
        let mut missing_configuration = result.clone();
        missing_configuration.programs[0].configuration_lookup_end = None;
        assert!(matches!(
            decode(&request, &missing_configuration),
            Err(TypeScriptProgramError::Lookup)
        ));
        let mut foreign_member = result.clone();
        foreign_member.programs[0].source_files.remove(1);
        assert!(matches!(
            decode(&request, &foreign_member),
            Err(TypeScriptProgramError::Identity)
        ));
        let mut lexical_this = result.clone();
        lexical_this.programs[0].property_bindings.as_mut().unwrap()[0].kind =
            TypeScriptProgramPropertyKind::PropertyDeclaration;
        assert!(matches!(
            decode(&request, &lexical_this),
            Err(TypeScriptProgramError::Source)
        ));
    }
    for receiver in [
        "this",
        "super",
        "(meter)",
        "meter.slot",
        "meter?",
        r"m\u0065ter",
    ] {
        let (request, result) = instance_property_declaration_fixture(receiver);
        assert!(
            matches!(
                decode(&request, &result),
                Err(TypeScriptProgramError::Source)
            ),
            "{receiver}"
        );
    }
}

#[test]
fn instance_property_declaration_packets_keep_duplicate_member_identity_across_kinds() {
    let (request, result) = instance_property_declaration_fixture("meter");
    for kind in [
        TypeScriptProgramPropertyKind::PropertySignature,
        TypeScriptProgramPropertyKind::ParameterProperty,
        TypeScriptProgramPropertyKind::PropertyDeclaration,
    ] {
        let mut duplicate = result.clone();
        let rows = duplicate.programs[0].property_bindings.as_mut().unwrap();
        let mut row = rows[0].clone();
        row.kind = kind;
        rows.push(row);
        assert!(matches!(
            decode(&request, &duplicate),
            Err(TypeScriptProgramError::Identity)
        ));
    }
}
