//! Repository-bound compiler policy must survive admission and durable recovery.
//! These controls distinguish each selected executor/template from the global
//! default without authorizing execution through repository-owned configuration.

use super::*;

fn request(service: &FirstSliceService, generation: GenerationId) -> TypeScriptProgramRequest {
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    serde_json::from_slice(&packets(snapshot.document())["request"]).unwrap()
}

#[test]
fn root_selection_precedes_registration_and_isolates_provider_changes() {
    let first_root = fixture();
    let second_root = fixture();
    let unbound_root = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(8).unwrap();
    let global = Arc::new(MockProvider::new(Mode::Capture, b"global-executor"));
    service
        .configure_typescript_program_provider(Some(global.clone()), &cancellation)
        .unwrap();
    let global_structural = service
        .provider_set_hash(FirstSliceIndexMode::Structural)
        .unwrap();
    let global_deep = service
        .provider_set_hash(FirstSliceIndexMode::Deep)
        .unwrap();
    let first_provider = Arc::new(MockProvider::new(Mode::Capture, b"first-executor"));
    let mut second_provider = MockProvider::new(Mode::Capture, b"second-executor");
    second_provider.template.profiles[0].id = "secondary".to_owned();
    second_provider.template.profiles[0]
        .options_overrides
        .insert("strict".to_owned(), json!(true));
    let second_provider = Arc::new(second_provider);
    for (root, provider) in [
        (first_root.path(), first_provider.clone()),
        (second_root.path(), second_provider.clone()),
    ] {
        service
            .configure_typescript_program_provider_for_root(root, Some(provider), &cancellation)
            .unwrap();
        assert_eq!(
            service
                .registered_repository_for_root(root, &cancellation)
                .unwrap(),
            None
        );
    }
    assert!(service.repositories.is_empty());
    assert!(
        service
            .pending_repository_registrations
            .lock()
            .unwrap()
            .is_empty()
    );
    let first = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    let second = service
        .index_repository(second_root.path(), &cancellation)
        .unwrap();
    let unbound = service
        .index_repository(unbound_root.path(), &cancellation)
        .unwrap();
    assert_eq!(first_provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(global.calls.load(Ordering::SeqCst), 1);
    assert_eq!(request(&service, first.generation).profiles[0].id, "root");
    let observed = request(&service, second.generation);
    assert_eq!(observed.profiles[0].id, "secondary");
    assert_eq!(
        observed.profiles[0].options_overrides["strict"],
        json!(true)
    );
    assert_eq!(
        service
            .provider_set_hash_for_repository(unbound.repository, FirstSliceIndexMode::Structural)
            .unwrap(),
        global_structural
    );
    assert_eq!(
        service
            .provider_set_hash_for_repository(unbound.repository, FirstSliceIndexMode::Deep)
            .unwrap(),
        global_deep
    );
    let second_hash = service
        .provider_set_hash_for_repository(second.repository, FirstSliceIndexMode::Deep)
        .unwrap();
    let first_hash = service
        .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Deep)
        .unwrap();
    let mut changed = MockProvider::new(Mode::Capture, b"first-executor");
    changed.template.profiles[0]
        .options_overrides
        .insert("strict".to_owned(), json!(true));
    let changed = Arc::new(changed);
    service
        .configure_typescript_program_provider_for_root(
            &first_root.path().join("."),
            Some(changed.clone()),
            &cancellation,
        )
        .unwrap();
    assert_ne!(
        service
            .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Deep)
            .unwrap(),
        first_hash
    );
    assert_eq!(
        service
            .provider_set_hash_for_repository(second.repository, FirstSliceIndexMode::Deep)
            .unwrap(),
        second_hash
    );
    let updated = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    assert_ne!(updated.generation, first.generation);
    assert_eq!(changed.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        request(&service, updated.generation).profiles[0].options_overrides["strict"],
        json!(true)
    );
    for (root, generation) in [
        (second_root.path(), second.generation),
        (unbound_root.path(), unbound.generation),
    ] {
        assert_eq!(
            service
                .index_repository(root, &cancellation)
                .unwrap()
                .generation,
            generation
        );
    }
    assert_eq!(second_provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(global.calls.load(Ordering::SeqCst), 1);
    service
        .configure_typescript_program_provider_for_root(first_root.path(), None, &cancellation)
        .unwrap();
    assert_eq!(
        service
            .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Deep)
            .unwrap(),
        global_deep
    );
    assert_ne!(
        service
            .index_repository(first_root.path(), &cancellation)
            .unwrap()
            .generation,
        updated.generation
    );
    assert_eq!(global.calls.load(Ordering::SeqCst), 2);
    service
        .configure_typescript_program_provider(None, &cancellation)
        .unwrap();
    assert_eq!(
        service
            .provider_set_hash_for_repository(second.repository, FirstSliceIndexMode::Deep)
            .unwrap(),
        second_hash
    );
    assert_eq!(
        service
            .index_repository(second_root.path(), &cancellation)
            .unwrap()
            .generation,
        second.generation
    );
    let without_default = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    assert!(
        packets(
            service
                .loaded_generation_snapshot(without_default.generation)
                .unwrap()
                .document()
        )
        .is_empty()
    );
}

#[test]
fn root_selection_survives_deferred_recovery_and_scopes_source_updates() {
    let first_root = fixture();
    let second_root = fixture();
    let state = temporary();
    let paths =
        RuntimePaths::new(state.path().join("state"), state.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let cancellation = Cancellation::new();
    let first_provider = Arc::new(MockProvider::new(Mode::Capture, b"first-durable-executor"));
    let second_provider = Arc::new(MockProvider::new(Mode::Capture, b"second-durable-executor"));
    let configure = |service: &mut FirstSliceService| {
        for (root, provider) in [
            (first_root.path(), first_provider.clone()),
            (second_root.path(), second_provider.clone()),
        ] {
            service
                .configure_typescript_program_provider_for_root(root, Some(provider), &cancellation)
                .unwrap();
        }
    };
    let mut service = FirstSliceService::new_durable(4, paths.state_dir(), &cancellation).unwrap();
    configure(&mut service);
    let first = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    let second = service
        .index_repository(second_root.path(), &cancellation)
        .unwrap();
    let first_hash = service
        .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Structural)
        .unwrap();
    let expected_second = request(&service, second.generation);
    drop(service);
    let (mut reopened, deferred) =
        FirstSliceService::open_durable_deferred(4, paths.state_dir()).unwrap();
    configure(&mut reopened);
    assert!(reopened.repositories.is_empty());
    assert_eq!(
        reopened
            .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Structural)
            .unwrap(),
        first_hash
    );
    reopened
        .install_deferred_restore(deferred.restore(&cancellation).unwrap(), &cancellation)
        .unwrap();
    for (root, generation) in [
        (first_root.path(), first.generation),
        (second_root.path(), second.generation),
    ] {
        assert_eq!(
            reopened
                .index_repository(root, &cancellation)
                .unwrap()
                .generation,
            generation
        );
    }
    assert_eq!(first_provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_provider.calls.load(Ordering::SeqCst), 1);
    let event_path = first_root.path().join("events.ts");
    let original = fs::read(&event_path).unwrap();
    let changed = "export const value = 29;\n";
    fs::write(&event_path, changed).unwrap();
    let edited = reopened
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    let edited_request = request(&reopened, edited.generation);
    assert_eq!(
        edited_request
            .sources
            .iter()
            .find(|source| source.path == "events.ts")
            .unwrap()
            .text,
        changed
    );
    assert_eq!(
        reopened
            .index_repository(second_root.path(), &cancellation)
            .unwrap()
            .generation,
        second.generation
    );
    assert_eq!(request(&reopened, second.generation), expected_second);
    assert_eq!(second_provider.calls.load(Ordering::SeqCst), 1);
    fs::write(&event_path, &original).unwrap();
    let restored = reopened
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    assert_ne!(restored.generation, edited.generation);
    assert_eq!(
        request(&reopened, restored.generation)
            .sources
            .iter()
            .find(|source| source.path == "events.ts")
            .unwrap()
            .text
            .as_bytes(),
        original
    );
    assert_eq!(first_provider.calls.load(Ordering::SeqCst), 3);
    assert_eq!(second_provider.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn root_selection_capacity_and_failed_configuration_preserve_existing_policy() {
    let first_root = fixture();
    let second_root = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    service.maximum_repositories = 1;
    let provider = Arc::new(MockProvider::new(Mode::Capture, b"retained-executor"));
    service
        .configure_typescript_program_provider_for_root(
            first_root.path(),
            Some(provider.clone()),
            &cancellation,
        )
        .unwrap();
    assert!(matches!(
        service.configure_typescript_program_provider_for_root(
            second_root.path(),
            Some(provider.clone()),
            &cancellation,
        ),
        Err(FirstSliceError::Retention)
    ));
    service
        .configure_typescript_program_provider_for_root(
            first_root.path(),
            Some(provider.clone()),
            &cancellation,
        )
        .unwrap();
    let mut invalid = MockProvider::new(Mode::Capture, b"invalid-executor");
    invalid.template.profiles.clear();
    assert!(
        service
            .configure_typescript_program_provider_for_root(
                first_root.path(),
                Some(Arc::new(invalid)),
                &cancellation,
            )
            .is_err()
    );
    let cancelled = Cancellation::new();
    cancelled.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        service.configure_typescript_program_provider_for_root(first_root.path(), None, &cancelled),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert!(
        service
            .configure_typescript_program_provider_for_root(
                &first_root.path().join("missing"),
                None,
                &cancellation,
            )
            .is_err()
    );
    assert!(matches!(
        service.configure_typescript_program_provider_for_root(
            &first_root.path().join("events.ts"),
            None,
            &cancellation,
        ),
        Err(FirstSliceError::Repository)
    ));
    assert_eq!(service.repository_typescript_program_providers.len(), 1);
    let first = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        service
            .provider_set_hash_for_repository(first.repository, FirstSliceIndexMode::Structural)
            .unwrap(),
        service
            .generation_metadata(first.generation)
            .unwrap()
            .provider_set_hash()
    );
    service
        .configure_typescript_program_provider_for_root(first_root.path(), None, &cancellation)
        .unwrap();
    service
        .configure_typescript_program_provider_for_root(
            second_root.path(),
            Some(provider),
            &cancellation,
        )
        .unwrap();
    assert_eq!(service.repository_typescript_program_providers.len(), 1);
}

#[test]
fn unavailable_root_provider_keeps_other_roots_on_their_retained_generations() {
    let first_root = fixture();
    let second_root = fixture();
    let cancellation = Cancellation::new();
    let mut service = FirstSliceService::new(4).unwrap();
    let first = service
        .index_repository(first_root.path(), &cancellation)
        .unwrap();
    let second = service
        .index_repository(second_root.path(), &cancellation)
        .unwrap();
    let failed = Arc::new(MockProvider::new(
        Mode::Unavailable,
        b"unavailable-executor",
    ));
    service
        .configure_typescript_program_provider_for_root(
            first_root.path(),
            Some(failed.clone()),
            &cancellation,
        )
        .unwrap();
    assert!(matches!(
        service.index_repository(first_root.path(), &cancellation),
        Err(FirstSliceError::Adapter)
    ));
    assert_eq!(
        service.active_generation_for(first.repository),
        Some(first.generation)
    );
    assert_eq!(
        service
            .index_repository(second_root.path(), &cancellation)
            .unwrap()
            .generation,
        second.generation
    );
    assert_eq!(failed.calls.load(Ordering::SeqCst), 1);
    assert!(
        packets(
            service
                .loaded_generation_snapshot(first.generation)
                .unwrap()
                .document()
        )
        .is_empty()
    );
    assert!(
        packets(
            service
                .loaded_generation_snapshot(second.generation)
                .unwrap()
                .document()
        )
        .is_empty()
    );
}
