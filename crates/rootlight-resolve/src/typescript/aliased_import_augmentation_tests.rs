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
