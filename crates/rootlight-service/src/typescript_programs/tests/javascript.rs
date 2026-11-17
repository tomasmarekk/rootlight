//! Configured compiler custody applies to JavaScript without relabeling sources.
//! The existing deterministic provider checks service admission and packet identity;
//! actual compiler/native execution remains a separate product qualification.

use super::*;

fn fixture() -> TempDir {
    let directory = temporary();
    for (path, text) in [
        (
            "tsconfig.json",
            "{\"compilerOptions\":{\"allowJs\":true,\"noEmit\":true,\"noLib\":true},\"files\":[\"main.js\",\"events.js\"]}\n",
        ),
        (
            "main.js",
            "// λ😀\nimport { value } from './events';\nexport const observed = value;\n",
        ),
        ("events.js", "export const value = 1;\n"),
    ] {
        fs::write(directory.path().join(path), text).unwrap();
    }
    directory
}

fn provider() -> Arc<MockProvider> {
    let mut provider = MockProvider::new(Mode::CertifiedCapture, b"javascript-compiler-custody");
    provider.extension = "js";
    provider.template.profiles[0]
        .options_overrides
        .insert("allowJs".to_owned(), json!(true));
    Arc::new(provider)
}

fn assert_native_javascript(document: &NormalizedIrDocument) {
    assert!(
        document
            .files
            .iter()
            .all(|file| file.language != "typescript")
    );
    for path in ["main.js", "events.js"] {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.language, "javascript");
        assert!(file.byte_length > 0);
    }
    assert_eq!(
        document
            .files
            .iter()
            .filter(|file| file.language == "javascript")
            .count(),
        2
    );
}

#[test]
fn configured_javascript_only_capture_retains_nonempty_program_and_exact_request_sources() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let provider = provider();
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    assert_native_javascript(document);
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        1,
        "configured JavaScript sources must reach the compiler provider"
    );
    let retained = packets(document);
    assert_eq!(retained.len(), 2);
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    assert_eq!(request.request_id, format!("generation-{generation}"));
    assert_eq!(request.sources.len(), 3);
    assert!(
        request
            .sources
            .iter()
            .all(|source| !source.path.ends_with(".ts"))
    );
    assert_eq!(
        request.profiles[0].options_overrides.get("allowJs"),
        Some(&json!(true))
    );
    for source in &request.sources {
        let file = document
            .files
            .iter()
            .find(|file| file.path == source.path)
            .unwrap();
        assert_eq!(source.file_id, file.id.to_string());
        assert_eq!(source.content_hash, file.content_hash.to_string());
        let physical = fs::read(directory.path().join(&source.path)).unwrap();
        assert_eq!(source.text.as_bytes(), physical.as_slice());
    }
    let response =
        decode_typescript_program_result(&request, &retained["response"], &cancellation).unwrap();
    assert_eq!(response.programs.len(), 1);
    let program = &response.programs[0];
    assert_eq!(program.source_files.len(), 2);
    assert_eq!(program.root_files.len(), 2);
    assert_eq!(program.imports.len(), 1);
    assert!(
        program
            .source_files
            .iter()
            .all(|member| member.path.ends_with(".js") && member.file_id.is_some())
    );
    assert_eq!(program.effective_options.get("allowJs"), Some(&json!(true)));
    assert!(response.lookups.iter().any(|lookup| lookup.outcome
        == rootlight_adapters::typescript_program::TypeScriptProgramLookupOutcome::NotAdmitted));
    {
        let observed = provider.packets.lock().unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(retained["request"], observed[0].0);
        assert_eq!(retained["response"], observed[0].1);
    }
    drop(snapshot);
    assert_eq!(
        service
            .index_repository(directory.path(), &cancellation)
            .unwrap()
            .generation,
        generation
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn configured_javascript_only_planning_retains_provider_and_configuration_fingerprints() {
    let directory = fixture();
    let cancellation = Cancellation::new();
    let provider = provider();
    let configured = ConfiguredProvider::new(provider.clone(), &cancellation).unwrap();
    let provider_input = configured.fingerprint().unwrap();
    let config_key = typescript_config_fingerprint(&[], &cancellation)
        .unwrap()
        .key();
    let old_identity = hash_static_components(&[
        b"rootlight.typescript-program-provider/1",
        provider.executor.as_bytes(),
        &provider.template.encode_template(&cancellation).unwrap(),
    ])
    .unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let first = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let inputs = service.incremental_inputs.get(&first).unwrap();
    assert_eq!(
        inputs.value(provider_input.key()),
        Some(provider_input.value())
    );
    let original_config = inputs
        .value(config_key)
        .expect("configured JavaScript uses a retained config fingerprint");
    assert_ne!(
        configured.identity().unwrap(),
        old_identity,
        "old generations without JavaScript capture must not keep the same provider identity"
    );
    fs::write(directory.path().join("tsconfig.json"), "{\"compilerOptions\":{\"allowJs\":true,\"noEmit\":true,\"noLib\":true,\"checkJs\":true},\"files\":[\"main.js\",\"events.js\"]}\n").unwrap();
    let changed = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    assert_ne!(first, changed);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    let inputs = service.incremental_inputs.get(&changed).unwrap();
    assert_eq!(
        inputs.value(provider_input.key()),
        Some(provider_input.value())
    );
    assert_ne!(inputs.value(config_key), Some(original_config));
    let snapshot = service.loaded_generation_snapshot(changed).unwrap();
    assert_native_javascript(snapshot.document());
    let retained = packets(snapshot.document());
    let request: TypeScriptProgramRequest = serde_json::from_slice(&retained["request"]).unwrap();
    let config = request
        .sources
        .iter()
        .find(|source| source.path == "tsconfig.json")
        .unwrap();
    let physical = fs::read(directory.path().join("tsconfig.json")).unwrap();
    assert_eq!(config.text.as_bytes(), physical.as_slice());
}

#[test]
fn configured_compiler_still_refuses_non_ecmascript_and_unconfigured_javascript() {
    let cancellation = Cancellation::new();
    let directory = temporary();
    fs::write(
        directory.path().join("main.rs"),
        "pub fn value() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(directory.path().join("tsconfig.json"), "{\"files\":[]}\n").unwrap();
    let provider = provider();
    let configured = ConfiguredProvider::new(provider.clone(), &cancellation).unwrap();
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(Some(provider.clone()), &cancellation)
        .unwrap();
    let generation = service
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    assert!(
        snapshot
            .document()
            .files
            .iter()
            .any(|file| file.language == "rust")
    );
    assert!(
        snapshot
            .document()
            .files
            .iter()
            .all(|file| !matches!(file.language.as_str(), "javascript" | "typescript"))
    );
    assert!(packets(snapshot.document()).is_empty());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        service.incremental_inputs[&generation].value(configured.fingerprint().unwrap().key()),
        None
    );
    drop(snapshot);
    let directory = fixture();
    let mut unconfigured = FirstSliceService::new(4).unwrap();
    let generation = unconfigured
        .index_repository(directory.path(), &cancellation)
        .unwrap()
        .generation;
    let snapshot = unconfigured.loaded_generation_snapshot(generation).unwrap();
    assert_native_javascript(snapshot.document());
    assert!(packets(snapshot.document()).is_empty());
    let config_key = typescript_config_fingerprint(&[], &cancellation)
        .unwrap()
        .key();
    assert_eq!(
        unconfigured.incremental_inputs[&generation].value(config_key),
        None
    );
}
