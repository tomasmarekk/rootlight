//! Configuration reuses native inventories from one immutable candidate index.
//! Work-boundary controls retain exact mapping, ambiguity, and source refusals.

use super::*;
use rootlight_ids::{GenerationId, RepositoryId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, EntityVisibility, FactEvidence, ProducerIdentity, SourceRef,
};

const CONFIG: &[u8] = br#"{"compilerOptions":{"baseUrl":".","paths":{"local/*":["src/*"]}}}"#;

struct Fixture {
    files: Vec<FileRecord>,
    entities: Vec<EntityRecord>,
    provenance: ProvenanceRecord,
    extensions: Vec<ExtensionEnvelope>,
}

impl Fixture {
    fn new() -> Self {
        let files = vec![
            file(1, "src/main.ts", b"import { value } from 'local/dep';"),
            file(2, "src/dep.ts", b"export const value = true;"),
            file(3, "tsconfig.json", CONFIG),
        ];
        let primary = &files[0];
        let hash = content_hash(b"native-inventory-fixture");
        let provenance = ProvenanceRecord {
            id: primary.provenance,
            repository: primary.repository,
            generation: primary.generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new("native-inventory-fixture", "1", hash).unwrap(),
            binary_digest: hash,
            frontend_version: None,
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierD,
            build_context: BuildContextIdentity::new(hash),
            input_sources: Vec::new(),
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: None,
        };
        let extensions = vec![
            rootlight_ir::new_typescript_module_import_envelope(
                primary.repository,
                primary.generation,
                primary.provenance,
                primary.evidence.source.clone().unwrap(),
                &rootlight_ir::TypeScriptModuleImport {
                    literal: SourceSpan::new(primary.id, 22, 31).unwrap(),
                    module: "local/dep".to_owned(),
                },
            )
            .unwrap(),
        ];
        let entities = files[..2]
            .iter()
            .enumerate()
            .map(|(index, file)| EntityRecord {
                id: SymbolId::from_bytes([u8::try_from(index + 10).unwrap(); 20]),
                repository: file.repository,
                generation: file.generation,
                kind: EntityKind::Module,
                language: "typescript".to_owned(),
                tier: AnalysisTier::TierD,
                canonical_name: file.path.clone(),
                display_name: file.path.clone(),
                qualified_name: file.path.clone(),
                container: Some(ContainerRef::File(file.id)),
                visibility: EntityVisibility::Unknown,
                flags: Vec::new(),
                provenance: file.provenance,
                evidence: file.evidence.clone(),
            })
            .collect();
        Self {
            files,
            entities,
            provenance,
            extensions,
        }
    }

    fn files(&self) -> BTreeMap<FileId, &FileRecord> {
        self.files.iter().map(|file| (file.id, file)).collect()
    }

    fn index(&self) -> TypeScriptIndex<'_> {
        TypeScriptIndex::build(
            &self.files(),
            &self.entities.iter().map(|e| (e.id, e)).collect(),
            &BTreeMap::from([(self.provenance.id, &self.provenance)]),
            &self.extensions,
            (&[], &[]),
            &Cancellation::new(),
        )
        .unwrap()
    }

    fn inputs(&self) -> [crate::TypeScriptConfigInput<'_>; 1] {
        [crate::TypeScriptConfigInput::new(self.files[2].id, CONFIG)]
    }

    fn span(&self) -> SourceSpan {
        self.extensions[0].evidence.source.as_ref().unwrap().span()
    }
}

fn file(identity: u8, path: &str, bytes: &[u8]) -> FileRecord {
    let id = FileId::from_bytes([identity; 20]);
    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let hash = content_hash(bytes);
    let length = u64::try_from(bytes.len()).unwrap();
    FileRecord {
        id,
        repository,
        generation,
        path: path.to_owned(),
        path_locator: None,
        content_hash: hash,
        byte_length: length,
        language: "typescript".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        provenance: FactId::from_bytes([3; 20]),
        evidence: FactEvidence {
            source: Some(SourceRef::new(
                repository,
                generation,
                SourceSpan::new(id, 0, length).unwrap(),
                hash,
                None,
            )),
            derivation: Vec::new(),
        },
    }
}

#[test]
fn configuration_reuses_native_maps_at_the_exact_remaining_work_boundary() {
    let fixture = Fixture::new();
    let files = fixture.files();
    let cancellation = Cancellation::new();
    let mut configuration_work = ResolutionWorkBudget::new(10_000);
    let configs = crate::typescript_config::Configurations::build(
        &files,
        &fixture.inputs(),
        &mut configuration_work,
        &cancellation,
    )
    .unwrap();
    let selection = configs
        .select(
            "src/main.ts",
            "local/dep",
            &mut configuration_work,
            &cancellation,
        )
        .unwrap();
    assert!(matches!(
        selection,
        crate::typescript_config::Selection::Mapped { .. }
    ));
    // One import, one candidate's bounded spelling, and its six physical suffixes.
    let floor = configuration_work.consumed() + 1 + 1 + 2 + 6;
    let mut index = fixture.index();
    assert_eq!(index.paths["src/dep.ts"].unwrap().id, fixture.files[1].id);
    assert_eq!(
        index.modules[&fixture.files[1].id].unwrap().id,
        fixture.entities[1].id
    );
    let mut work = ResolutionWorkBudget::new(floor);
    index
        .configure(&files, &fixture.inputs(), &mut work, &cancellation)
        .unwrap();
    assert_eq!(work.consumed(), floor);
    assert_eq!(
        index.targets[&fixture.span()].unwrap().0.id,
        fixture.entities[1].id
    );
    assert!(index.configured.contains_key(&fixture.span()));

    let mut short = fixture.index();
    assert!(matches!(
        short.configure(
            &files,
            &fixture.inputs(),
            &mut ResolutionWorkBudget::new(floor - 1),
            &cancellation
        ),
        Err(crate::TypeScriptConfigError::Resolution(
            ResolutionError::WorkLimit { .. }
        ))
    ));
    assert!(short.targets[&fixture.span()].is_none());
    assert!(short.configured.is_empty());
}

#[test]
fn rebuilt_native_maps_preserve_duplicate_stale_and_changed_target_refusals() {
    for case in [
        "duplicate-path",
        "duplicate-module",
        "stale-module",
        "changed-path",
    ] {
        let mut fixture = Fixture::new();
        match case {
            "duplicate-path" => fixture.files.push(file(4, "src/dep.ts", b"duplicate")),
            "duplicate-module" => {
                let mut duplicate = fixture.entities[1].clone();
                duplicate.id = SymbolId::from_bytes([12; 20]);
                fixture.entities.push(duplicate);
            }
            "stale-module" => fixture.entities[1].generation = GenerationId::from_bytes([9; 20]),
            "changed-path" => fixture.files[1].path = "other/dep.ts".to_owned(),
            _ => unreachable!(),
        }
        let mut index = fixture.index();
        index
            .configure(
                &fixture.files(),
                &fixture.inputs(),
                &mut ResolutionWorkBudget::new(10_000),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(index.targets[&fixture.span()].is_none(), "{case}");
        assert!(index.configured.is_empty(), "{case}");
    }
}

#[test]
fn retained_native_maps_do_not_admit_changed_configuration_bytes() {
    let fixture = Fixture::new();
    let mut index = fixture.index();
    assert!(matches!(
        index.configure(
            &fixture.files(),
            &[crate::TypeScriptConfigInput::new(
                fixture.files[2].id,
                b"{}"
            )],
            &mut ResolutionWorkBudget::new(10_000),
            &Cancellation::new()
        ),
        Err(crate::TypeScriptConfigError::SourceIdentity)
    ));
    assert!(index.targets[&fixture.span()].is_none());
    assert!(index.configured.is_empty());
}
