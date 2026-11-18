//! Package data can complete a project Field proof without becoming native IR.
//! The existing mock Program passes through real typed ingress and the resolver;
//! external configuration, metadata members and unavailable lookups stay unproved.

use super::*;

#[derive(Clone, Copy)]
enum ContextMode {
    Complete,
    MetadataMember,
    ConfigurationRead,
    Unavailable,
}

struct ContextProvider {
    inner: Provider,
    mode: ContextMode,
}

impl ContextProvider {
    fn new(mode: ContextMode) -> Self {
        let mut inner = Provider::new(ORIGINAL, Mode::Complete);
        let context: serde_json::Value =
            serde_json::from_str(include_str!("package_context.json")).unwrap();
        inner.template.package_context =
            Some(serde_json::from_value(context["request"].clone()).unwrap());
        Self { inner, mode }
    }
}

impl FirstSliceTypeScriptProgramProvider for ContextProvider {
    fn identity(&self) -> ContentHash {
        content_hash(b"property-package-context-test-provider")
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.inner.template
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        let mut response: serde_json::Value =
            serde_json::from_slice(&self.inner.capture(request, cancellation)?).unwrap();
        let material: serde_json::Value =
            serde_json::from_str(include_str!("package_context.json")).unwrap();
        let inventory = &material["inventory"];
        let lookup = |file: &serde_json::Value| {
            json!({"operation":"read_file","path":file["path"],"outcome":"present",
                "content_hash":file["content_hash"],"origin":"package_context",
                "context_digest":inventory["sha256"],"sha256":file["sha256"]})
        };
        let declaration = &inventory["files"][0];
        let metadata = &inventory["files"][1];
        let lookups = response["lookups"].as_array_mut().unwrap();
        if matches!(self.mode, ContextMode::ConfigurationRead) {
            lookups.insert(1, lookup(metadata));
        } else {
            lookups.push(lookup(metadata));
        }
        lookups.push(lookup(declaration));
        if matches!(self.mode, ContextMode::Unavailable) {
            lookups.push(json!({"operation":"read_file",
                "path":"/__rootlight_project__/node_modules/unavailable/index.d.ts",
                "outcome":"not_admitted","origin":"package_context",
                "context_digest":inventory["sha256"]}));
        }
        let end = lookups.len();
        let program = &mut response["programs"][0];
        program["lookup_end"] = json!(end);
        if matches!(self.mode, ContextMode::ConfigurationRead) {
            program["configuration_lookup_end"] = json!(2);
        }
        let member = if matches!(self.mode, ContextMode::MetadataMember) {
            metadata
        } else {
            declaration
        };
        program["source_files"].as_array_mut().unwrap().push(json!({
            "path":member["path"],"origin":"package_context",
            "content_hash":member["content_hash"],"sha256":member["sha256"]}));
        response["package_context"] = inventory.clone();
        Ok(serde_json::to_vec(&response).unwrap())
    }
}

fn indexed_context(mode: ContextMode) -> (TempDir, FirstSliceService, GenerationId) {
    let root = fixture(ORIGINAL, false);
    let mut service = FirstSliceService::new(4).unwrap();
    service
        .configure_typescript_program_provider(
            Some(Arc::new(ContextProvider::new(mode))),
            &Cancellation::new(),
        )
        .unwrap();
    let generation = service
        .index_repository(root.path(), &Cancellation::new())
        .unwrap()
        .generation;
    (root, service, generation)
}

#[test]
fn property_context_reads_and_declaration_members_preserve_project_field_authority() {
    let (_root, service, generation) = indexed_context(ContextMode::Complete);
    let snapshot = service.loaded_generation_snapshot(generation).unwrap();
    let document = snapshot.document();
    let selected = proof(document);
    assert_eq!(selected.profiles.len(), 1);
    assert_eq!(selected.profiles[0].configuration_sources.len(), 1);
    for source in &selected.profiles[0].configuration_sources {
        let file = document
            .files
            .iter()
            .find(|f| f.id == source.span().file())
            .unwrap();
        assert_eq!(file.path, "tsconfig.json");
    }
    assert_eq!(document.files.len(), 4);
    assert!(
        document
            .files
            .iter()
            .all(|f| !f.path.contains("node_modules"))
    );
    let field = document
        .entities
        .iter()
        .find(|e| e.id == selected.target)
        .unwrap();
    assert_eq!(field.kind, EntityKind::Field);
    assert_eq!(field.canonical_name, ORIGINAL.field);
    let file = document
        .files
        .iter()
        .find(|f| f.id == selected.declaration.span().file())
        .unwrap();
    assert_eq!(file.path, ORIGINAL.contract);
}

#[test]
fn property_context_metadata_members_configuration_reads_and_unavailable_context_remain_unproved() {
    for mode in [
        ContextMode::MetadataMember,
        ContextMode::ConfigurationRead,
        ContextMode::Unavailable,
    ] {
        let (_root, service, generation) = indexed_context(mode);
        let snapshot = service.loaded_generation_snapshot(generation).unwrap();
        let document = snapshot.document();
        let references = document
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind == REFERENCE)
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 1);
        assert!(matches!(
            references[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(
            !document
                .provenance
                .iter()
                .any(|p| p.rule.as_deref() == Some(RULE))
        );
        assert!(
            !document
                .relations
                .iter()
                .any(|r| r.predicate == RelationPredicate::Calls
                    && document
                        .entities
                        .iter()
                        .any(|e| r.object == RelationEndpoint::Entity(e.id)
                            && e.kind == EntityKind::Field))
        );
    }
}
