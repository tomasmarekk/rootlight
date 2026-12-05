//! Exercise daemon projection and retained-generation admission over durable fixture data.

use super::super::durable_test_tempdir;
use super::*;
use rootlight_ids::{FileIdentity, derive_file};
use rootlight_runtime::RuntimePaths;
use rootlight_vfs::RelativePath;

fn context(minor: u32) -> FirstSliceIpcContext {
    let deadline = Instant::now() + Duration::from_secs(60);
    FirstSliceIpcContext {
        client_instance_id: ClientInstanceId::SYSTEM,
        selected_protocol_minor: minor,
        cancellation: Cancellation::with_deadline(deadline),
        deadline: Some(deadline),
        effective_budget: None,
        index_admission: None,
    }
}

fn file_id(repository: RepositoryId, path: &str) -> FileId {
    let path = RelativePath::parse(Path::new(path)).unwrap();
    derive_file(FileIdentity {
        repository,
        path_identity: path.identity_bytes(),
    })
    .id()
}

fn selected_source(
    repository: RepositoryId,
    generation: GenerationId,
    path: &str,
    raw: &[u8],
) -> SourceRef {
    SourceRef::new(
        repository,
        generation,
        SourceSpan::new(
            file_id(repository, path),
            0,
            u64::try_from(raw.len()).unwrap(),
        )
        .unwrap(),
        content_hash(raw),
        None,
    )
}

fn request(source: &SourceRef) -> daemon::SourceEditorConfigRequest {
    daemon::SourceEditorConfigRequest {
        schema_version: Some(schema_version()),
        source: Some(source_ref_to_wire(source)),
    }
}

fn source_bytes<'a>(wire: &daemon::FirstSliceSourceRef, bytes: &'a [u8]) -> &'a [u8] {
    let range = usize::try_from(wire.start_byte).unwrap()..usize::try_from(wire.end_byte).unwrap();
    &bytes[range]
}

#[test]
fn source_editorconfig_retains_empty_target_cross_file_authority_and_private_readiness() {
    use daemon::{
        source_editor_config_derivation::Kind as Derived, source_editor_config_response::Outcome,
        source_editor_config_value::Kind as Value,
    };

    let fixture = durable_test_tempdir();
    let state = durable_test_tempdir();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let outer = b"root = true\n[*]\nindent_size = tab\ninsert_final_newline = true\n";
    let inner = b"[*.md]\ntab_width = 4\ninsert_final_newline = false\n";
    std::fs::write(fixture.path().join(".editorconfig"), outer).unwrap();
    std::fs::create_dir(fixture.path().join("docs")).unwrap();
    std::fs::write(fixture.path().join("docs/.editorconfig"), inner).unwrap();
    std::fs::write(fixture.path().join("docs/guide.md"), b"").unwrap();
    let context = context(SOURCE_EDITORCONFIG_PROTOCOL_MINOR);
    let mut service =
        FirstSliceService::new_durable(2, paths.state_dir(), &context.cancellation).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &context.cancellation)
        .unwrap();
    let selected = selected_source(receipt.repository, receipt.generation, "docs/guide.md", b"");
    let wire = request(&selected);
    let inbound = FirstSliceIpcRequest::SourceEditorConfig(wire.clone());
    assert_eq!(
        request_repository(&inbound).unwrap(),
        Some(receipt.repository)
    );
    assert!(!source_only::ready(&service, &inbound, &context).unwrap());
    let recovery = RepositoryRecoveryState {
        generation: receipt.generation,
        operation: None,
        phase: RepositoryRecoveryPhase::RetainedHistory,
        current: true,
    };
    retained_recovery::guard(&service, &inbound, &context, receipt.repository, recovery).unwrap();
    let missing = GenerationId::from_bytes([119; 20]);
    let missing_source = selected_source(receipt.repository, missing, "docs/guide.md", b"");
    let unavailable = retained_recovery::guard(
        &service,
        &FirstSliceIpcRequest::SourceEditorConfig(request(&missing_source)),
        &context,
        receipt.repository,
        recovery,
    )
    .unwrap_err();
    assert_eq!(unavailable.code(), ErrorCode::Busy);
    assert_eq!(unavailable.generation(), Some(missing));

    let response = execute(&service, wire, &context).unwrap();
    assert_eq!(response.path, "docs/guide.md");
    assert_eq!(response.schema_version, Some(schema_version()));
    assert_eq!(response.source, Some(source_ref_to_wire(&selected)));
    let Some(Outcome::Effective(settings)) = response.outcome else {
        panic!("expected complete settings")
    };
    let root = settings.root.unwrap();
    assert!(root.directory.is_empty() && root.section.is_none());
    assert_eq!(source_bytes(root.value.as_ref().unwrap(), outer), b"true");
    let [indent, final_newline, tab] = settings.properties.as_slice() else {
        panic!("expected ordered settings")
    };
    assert_eq!(
        (&*indent.name, &*final_newline.name, &*tab.name),
        ("indent_size", "insert_final_newline", "tab_width")
    );
    assert_eq!(indent.value.as_ref().unwrap().kind, Some(Value::Columns(4)));
    assert_eq!(tab.value.as_ref().unwrap().kind, Some(Value::Columns(4)));
    assert_eq!(
        final_newline.value.as_ref().unwrap().kind,
        Some(Value::Boolean(false))
    );
    assert_eq!(indent.evidence, tab.evidence);
    let evidence = indent.evidence.as_ref().unwrap().value.as_ref().unwrap();
    assert_eq!(
        evidence.file,
        Some(file_to_wire(file_id(
            receipt.repository,
            "docs/.editorconfig"
        )))
    );
    assert_eq!(
        evidence.generation,
        Some(generation_to_wire(receipt.generation))
    );
    assert_eq!(source_bytes(evidence, inner), b"4");
    let Some(Derived::IndentSizeFromTabWidth(rule)) = &indent.derivation.as_ref().unwrap().kind
    else {
        panic!("expected the original tab request as supporting authority");
    };
    let tab_request = rule.tab_request.as_ref().unwrap().value.as_ref().unwrap();
    assert_eq!(
        tab_request.file,
        Some(file_to_wire(file_id(receipt.repository, ".editorconfig")))
    );
    assert_eq!(source_bytes(tab_request, outer), b"tab");
}

#[test]
fn source_editorconfig_rejects_partial_selectors_and_projects_authentic_unknown() {
    use daemon::{
        source_editor_config_evaluation_unknown::Kind, source_editor_config_response::Outcome,
        source_editor_config_unknown::Reason,
    };

    assert_eq!(
        require_protocol(SOURCE_EDITORCONFIG_PROTOCOL_MINOR - 1)
            .unwrap_err()
            .code(),
        unsupported_capability().code()
    );
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let target = selected_source(repository, generation, "docs/guide.md", b"content");
    let mut partial = request(&target);
    partial.source.as_mut().unwrap().start_byte = 1;
    assert_eq!(
        request_source(&partial).unwrap_err().code(),
        ErrorCode::InvalidArgument
    );

    let invalid_source = selected_source(repository, generation, "docs/.editorconfig", b"[broken");
    let result = SourceEditorConfigResult {
        source: target.clone(),
        path: "docs/guide.md".to_owned(),
        outcome: SourceEditorConfigOutcome::Unknown {
            reason: SourceEditorConfigUnknown::Evaluation(EditorConfigUnknown::Unsupported {
                directory: "docs".to_owned(),
                reason: EditorConfigParseFailure::Line,
                source: Box::new(invalid_source.clone()),
            }),
        },
        trust: rootlight_query::RepositoryDataTrust::UntrustedRepositoryData,
    };
    let response = project(result, &Cancellation::new()).unwrap();
    assert_eq!(response.source, Some(source_ref_to_wire(&target)));
    let Some(Outcome::Unknown(daemon::SourceEditorConfigUnknown {
        reason:
            Some(Reason::Evaluation(daemon::SourceEditorConfigEvaluationUnknown {
                kind: Some(Kind::Unsupported(error)),
            })),
    })) = response.outcome
    else {
        panic!("expected exactly the typed parse uncertainty")
    };
    assert_eq!(error.directory, "docs");
    assert_eq!(
        error.reason,
        daemon::SourceEditorConfigParseFailure::Line as i32
    );
    assert_eq!(error.source, Some(source_ref_to_wire(&invalid_source)));
}
