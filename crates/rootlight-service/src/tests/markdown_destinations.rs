//! Ordinary source navigation follows the physical sibling in each indexed generation.

use super::*;
use rootlight_query::SourceOccurrencesReadRequest;

#[test]
fn markdown_sibling_destinations_follow_physical_documents_across_rename() {
    let fixture = durable_test_tempdir();
    let guides = fixture.path().join("guides");
    fs::create_dir(&guides).unwrap();
    fs::create_dir(fixture.path().join("other")).unwrap();
    let host = "# Sample Heading\n\n[local](./chapter.md) [bare](chapter.md) [anchor](#sample-heading) [url](https://example.test/chapter.md) [missing](absent.md)\n";
    fs::write(guides.join("index.md"), host).unwrap();
    fs::write(guides.join("chapter.md"), "# Right document\n").unwrap();
    fs::write(fixture.path().join("other/chapter.md"), "# Decoy\n").unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable(3, paths.state_dir(), &deadline()).unwrap();
    for generation in 0..3 {
        if generation == 1 {
            fs::rename(guides.join("chapter.md"), guides.join("renamed.md")).unwrap();
        } else if generation == 2 {
            fs::rename(guides.join("renamed.md"), guides.join("chapter.md")).unwrap();
        }
        let receipt = service
            .index_repository(fixture.path(), &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let host_file = document
            .files
            .iter()
            .find(|file| file.path == "guides/index.md")
            .unwrap();
        let target = document
            .files
            .iter()
            .find(|file| file.path == "guides/chapter.md")
            .map(|file| {
                let modules = document
                    .entities
                    .iter()
                    .filter(|e| {
                        e.container == Some(rootlight_ir::ContainerRef::File(file.id))
                            && e.kind == EntityKind::Module
                            && e.evidence.source == file.evidence.source
                    })
                    .map(|e| e.id)
                    .collect::<Vec<_>>();
                let [module] = modules.as_slice() else {
                    panic!("expected exactly one physical file module: {modules:?}");
                };
                *module
            });
        let mut cursor = 0;
        for raw in [
            "./chapter.md",
            "chapter.md",
            "#sample-heading",
            "https://example.test/chapter.md",
            "absent.md",
        ] {
            let lo = host[cursor..].find(raw).unwrap() + cursor;
            cursor = lo + raw.len();
            let span = rootlight_ir::SourceSpan::new(
                host_file.id,
                u64::try_from(lo).unwrap(),
                u64::try_from(cursor).unwrap(),
            )
            .unwrap();
            let source = rootlight_ir::SourceRef::new(
                receipt.repository,
                receipt.generation,
                span,
                host_file.content_hash,
                None,
            );
            let result = service
                .code_occurrences(
                    SourceOccurrencesReadRequest::new(source, None),
                    QueryBudget::default(),
                    &deadline(),
                )
                .unwrap();
            let destinations = result
                .occurrences()
                .iter()
                .filter(|r| {
                    r.role == OccurrenceRole::Reference
                        && r.syntax_kind == "markdown.link_destination.reference"
                })
                .collect::<Vec<_>>();
            let [site] = destinations.as_slice() else {
                panic!("expected one written destination at {raw}: {destinations:?}")
            };
            let edges = document
                .relations
                .iter()
                .filter(|r| {
                    r.subject == RelationEndpoint::Occurrence(site.id)
                        && r.predicate == RelationPredicate::RefersTo
                })
                .collect::<Vec<_>>();
            if let Some(symbol) = target.filter(|_| matches!(raw, "./chapter.md" | "chapter.md")) {
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
                let [edge] = edges.as_slice() else {
                    panic!("expected one source-anchored edge: {edges:?}");
                };
                assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
            } else {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{raw}"
                );
                assert!(edges.is_empty(), "{raw}");
            }
        }
    }
}
