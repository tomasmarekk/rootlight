//! Exact structural authority for an additional compiler-selected declaration.

use super::*;
use rootlight_ids::{FileId, GenerationId, RepositoryId};
use rootlight_ir::{
    EntityFlag, EntityVisibility, FactEvidence, FileRecord, ProducerIdentity, ProvenanceRecord,
};

#[test]
fn relative_augmentation_scope_requires_the_actual_file_module_and_containment() {
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let module = SymbolId::from_bytes([4; 20]);
    let namespace = SymbolId::from_bytes([5; 20]);
    let text = b"export {};\ndeclare module './view' { interface Model {} }";
    let len = u64::try_from(text.len()).unwrap();
    let hash = content_hash(text);
    let source = |start, end| {
        SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, start, end).unwrap(),
            hash,
            None,
        )
    };
    let evidence = |source| FactEvidence {
        source: Some(source),
        derivation: Vec::new(),
    };
    let whole = source(0, len);
    let scope = source(11, len);
    let declaration = source(37, 55);
    let context = BuildContextIdentity::new(content_hash(b"typescript-project"));
    let mut producer = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository,
        generation,
        producer_kind: ProducerKind::Derivation,
        producer: ProducerIdentity::new("rootlight-project-semantics", "1", context.digest())
            .unwrap(),
        binary_digest: content_hash(b"project-structural"),
        frontend_version: Some("rootlight-project-structural-v1".to_owned()),
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        build_context: context,
        input_sources: vec![whole.clone()],
        evidence_sources: vec![whole.clone()],
        derivation_parents: Vec::new(),
        rule: Some("rootlight.project-structural.v1".to_owned()),
    };
    producer.id = derive_provenance_record_id(&producer).unwrap();
    let entity = |id, kind, name: &str, container, anchor| EntityRecord {
        id,
        repository,
        generation,
        kind,
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        canonical_name: name.to_owned(),
        display_name: name.to_owned(),
        qualified_name: name.to_owned(),
        container: Some(container),
        visibility: EntityVisibility::Public,
        flags: Vec::new(),
        provenance: producer.id,
        evidence: evidence(anchor),
    };
    let mut document = NormalizedIrDocument::empty(repository, generation);
    document.files.push(FileRecord {
        id: file,
        repository,
        generation,
        path: "augmentation.ts".to_owned(),
        path_locator: None,
        content_hash: hash,
        byte_length: len,
        language: "typescript".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        provenance: producer.id,
        evidence: evidence(whole.clone()),
    });
    document.entities.push(entity(
        module,
        EntityKind::Module,
        "augmentation.ts",
        ContainerRef::File(file),
        whole,
    ));
    document.entities.push(entity(
        namespace,
        EntityKind::Namespace,
        "./view",
        ContainerRef::Entity(module),
        scope.clone(),
    ));
    document.provenance.push(producer);
    let cancellation = Cancellation::new();
    let frame = SelectionFrame::build(&document, &cancellation).unwrap();
    assert_eq!(
        relative_augmentation_scope(&frame, namespace, &declaration),
        Some(&scope)
    );
    assert!(relative_augmentation_scope(&frame, namespace, &source(0, 10)).is_none());
    assert!(relative_augmentation_scope(&frame, namespace, &scope).is_none());
    document.entities[1].flags.push(EntityFlag::Synthetic);
    let frame = SelectionFrame::build(&document, &cancellation).unwrap();
    assert!(relative_augmentation_scope(&frame, namespace, &declaration).is_none());
}

#[test]
fn direct_augmentation_requires_the_exact_relative_module_without_an_alternative() {
    let file = FileId::from_bytes([1; 20]);
    let from = "/__rootlight_project__/types/test/augmentation.ts";
    let to = "/__rootlight_project__/types/model.d.ts";
    let mut inputs = BTreeMap::from([(from.to_owned(), ("", file)), (to.to_owned(), ("", file))]);
    assert!(matches_direct_augmentation_route(
        from, "../model", to, &inputs
    ));
    assert!(!matches_direct_augmentation_route(
        from, "../other", to, &inputs
    ));
    assert!(!matches_direct_augmentation_route(
        from,
        "../../../model",
        to,
        &inputs
    ));
    assert!(!matches_direct_augmentation_route(
        from, "model", to, &inputs
    ));
    inputs.insert(
        "/__rootlight_project__/types/model.ts".to_owned(),
        ("", file),
    );
    assert!(!matches_direct_augmentation_route(
        from, "../model", to, &inputs
    ));
}

#[test]
fn direct_augmentation_is_distinct_and_requires_every_applicable_program() {
    let file = FileId::from_bytes([1; 20]);
    let span = SourceSpan::new(file, 9, 14).unwrap();
    let packet = serde_json::json!({
        "importer":"/__rootlight_project__/main.ts", "statement":{"start":0,"end":32},
        "module_literal":{"start":23,"end":32}, "specifier":{"start":9,"end":14},
        "imported":{"start":9,"end":14}, "local":{"start":9,"end":14},
        "imported_name":"Model", "local_name":"Model", "module":"./model",
        "physical_module":"/__rootlight_project__/model.ts", "type_only":false,
        "declarations":[
            {"path":"/__rootlight_project__/augment.ts", "kind":"interface", "declaration":{"start":30,"end":50}, "name":{"start":40,"end":45}},
            {"path":"/__rootlight_project__/model.ts", "kind":"interface", "declaration":{"start":0,"end":20}, "name":{"start":10,"end":15}}
        ]
    });
    let observed = observation_for(&packet, BindingShape::DirectAugmentation).unwrap();
    assert!(observation(&packet).is_none());
    let selected_files = serde_json::json!([
        "/__rootlight_project__/augment.ts",
        "/__rootlight_project__/model.ts"
    ]);
    assert!(direct_declarations(
        &observed,
        selected_files.as_array().unwrap()
    ));
    let claimed_files = serde_json::json!(["/__rootlight_project__/barrel.ts"]);
    assert!(!direct_declarations(
        &observed,
        claimed_files.as_array().unwrap()
    ));
    let mut incompatible = observed.clone();
    let mut physical_class = incompatible.declarations[1].clone();
    physical_class.kind = EntityKind::Class;
    incompatible.declarations.push(physical_class);
    assert!(!direct_declarations(
        &incompatible,
        selected_files.as_array().unwrap()
    ));
    let mut incomplete = observed.clone();
    incomplete.declarations.remove(0);
    assert!(!direct_declarations(
        &incomplete,
        selected_files.as_array().unwrap()
    ));
    let mut mismatched = observed.clone();
    mismatched.physical_module = "/__rootlight_project__/barrel.ts";

    let admitted = BTreeSet::from([file]);
    let absent = BTreeSet::new();
    let program = |members| program::AliasProgram {
        packet: &packet,
        members,
        reads: &admitted,
        valid: true,
        configurations: &[],
        library_config_read: false,
    };
    let inputs = BTreeMap::new();
    let mut programs = program::AliasFrame {
        inputs: &inputs,
        programs: vec![program(&admitted), program(&admitted)],
    };
    let row = |observation| BTreeMap::from([(span, Some(observation))]);
    let same = [row(observed.clone()), row(observed.clone())];
    assert_eq!(unanimous(span, &programs, &same).unwrap().1, 0b11);
    let conflict = [row(observed.clone()), row(mismatched)];
    assert!(unanimous(span, &programs, &conflict).is_none());
    let one_missing = [row(observed), BTreeMap::new()];
    assert!(unanimous(span, &programs, &one_missing).is_none());
    programs.programs[1] = program(&absent);
    assert_eq!(unanimous(span, &programs, &one_missing).unwrap().1, 0b01);
}
