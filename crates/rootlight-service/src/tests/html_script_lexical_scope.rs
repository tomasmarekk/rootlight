//! HTML guest name queries preserve in-script lexical candidates and source custody.
//! An indexed sibling script or a repository name match does not establish a binding.

use super::*;
use rootlight_ir::{CoverageStatus, SourceRef, SourceSpan};
use rootlight_query::SourceOccurrencesReadRequest;

const VIEW: &str = r#"<main>
<script>
var sharedValue = 2;
function localExample() { var localValue = 1; return localValue; }
function sharedExample() { var sharedValue = 3; return sharedValue; }
function siblingExample() { return siblingOnly; }
function runtimeExample() { return new ExternalRuntime(); }
</script>
<script>
var localValue = 8;
var siblingOnly = 13;
class ExternalRuntime {}
</script>
</main>
"#;

const DECOYS: &str = "var localValue = 9; var siblingOnly = 17; class ExternalRuntime {}\n";

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn source_occurrences_keep_html_script_references_inside_their_guest() {
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let fixture = durable_test_tempdir();
    fs::write(fixture.path().join("view.html"), VIEW).unwrap();
    fs::write(fixture.path().join("decoys.js"), DECOYS).unwrap();

    let mut service = FirstSliceService::new_durable(2, paths.state_dir(), &deadline()).unwrap();
    let receipt = service
        .index_repository(fixture.path(), &deadline())
        .unwrap();
    assert_eq!(receipt.indexed_files, 2);

    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let host = document
        .files
        .iter()
        .find(|file| file.path == "view.html")
        .unwrap();
    let file = host.id;
    assert_eq!(host.language, "html");
    assert_eq!(host.content_hash, content_hash(VIEW.as_bytes()));
    let span = |marker: &str, name: &str| {
        let start = VIEW.find(marker).unwrap() + marker.find(name).unwrap();
        SourceSpan::new(
            file,
            u64::try_from(start).unwrap(),
            u64::try_from(start + name.len()).unwrap(),
        )
        .unwrap()
    };
    let definition = |marker, name| {
        let expected = span(marker, name);
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition && site.source.span() == expected
            })
            .collect::<Vec<_>>();
        let [site] = definitions.as_slice() else {
            panic!("one exact Definition for {marker}: {definitions:?}");
        };
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("resolved Definition for {marker}");
        };
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.language, "javascript");
        assert_eq!(entity.canonical_name, name);
        symbol
    };
    let local = definition("var localValue = 1", "localValue");
    let sibling = definition("var localValue = 8", "localValue");
    let outer = definition("var sharedValue = 2", "sharedValue");
    let inner = definition("var sharedValue = 3", "sharedValue");
    assert_ne!(local, sibling);
    assert_ne!(outer, inner);
    for (path, name) in [
        ("view.html", "siblingOnly"),
        ("decoys.js", "siblingOnly"),
        ("decoys.js", "ExternalRuntime"),
    ] {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap()
            .id;
        assert!(
            document.entities.iter().any(|entity| {
                entity.language == "javascript"
                    && entity.canonical_name == name
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == file)
            }),
            "indexed decoy {path}:{name}"
        );
    }
    let constructor = span("new ExternalRuntime()", "ExternalRuntime");
    assert!(!document.relations.iter().any(|edge| {
        matches!(
            edge.predicate,
            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
        ) && edge.evidence.source.as_ref().is_some_and(|source| {
            source.span().file() == file && source.span().start_byte() == constructor.start_byte()
        })
    }));
    drop(snapshot);

    let occurrences = |span| {
        let source = SourceRef::new(
            receipt.repository,
            receipt.generation,
            span,
            content_hash(VIEW.as_bytes()),
            None,
        );
        let response = service
            .code_occurrences(
                SourceOccurrencesReadRequest::new(source.clone(), None),
                QueryBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert_eq!(response.source(), &source);
        assert!(!response.occurrences().is_empty());
        assert!(response.occurrences().iter().all(|site| {
            site.source.span() == source.span()
                && site.source.repository() == source.repository()
                && site.source.generation() == source.generation()
                && site.source.content_hash() == source.content_hash()
        }));
        response
    };
    for (marker, name, expected) in [
        ("return localValue;", "localValue", BTreeSet::from([local])),
        (
            "return sharedValue;",
            "sharedValue",
            BTreeSet::from([outer, inner]),
        ),
        ("return siblingOnly;", "siblingOnly", BTreeSet::new()),
        ("new ExternalRuntime()", "ExternalRuntime", BTreeSet::new()),
    ] {
        let response = occurrences(span(marker, name));
        let references = response
            .occurrences()
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntax_kind == "javascript.identifier.reference"
            })
            .collect::<Vec<_>>();
        let [reference] = references.as_slice() else {
            panic!("one exact lexical Reference for {marker}: {references:?}");
        };
        if expected.is_empty() {
            assert_eq!(
                reference.target,
                OccurrenceTarget::Unresolved {
                    text_hash: content_hash(name.as_bytes())
                }
            );
        } else {
            let OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } = &reference.target
            else {
                panic!("Tier D preserves lexical candidates for {marker}: {reference:?}");
            };
            assert_eq!(symbols.iter().copied().collect::<BTreeSet<_>>(), expected);
            assert_eq!(*total_count, u64::try_from(expected.len()).unwrap());
            assert_eq!(*completeness, CoverageStatus::Complete);
        }
    }
    let response = occurrences(constructor);
    let call_sites = response
        .occurrences()
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
        .collect::<Vec<_>>();
    let [call] = call_sites.as_slice() else {
        panic!("one exact constructor site: {call_sites:?}");
    };
    assert_eq!(call.syntax_kind, "javascript.unproved_constructor.call");
    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
}
