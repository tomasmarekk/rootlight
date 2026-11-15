//! Conditional branch witnesses coexist with anonymous object-shape metadata.

use super::*;
use rootlight_adapter_sdk::{execute_parse, typescript_infer_bindings};

#[test]
fn typescript_conditional_object_shapes_preserve_infer_owner_metadata() {
    let source = "type Box<T> = T extends { method(value: infer Local): infer Local } ? { selected: Local } : never;";
    let case = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    let fixture = Fixture::new(case, source.as_bytes());
    let native = Arc::new(provider());
    let budget = limits();
    let request = request(&fixture.snapshot, &fixture.source, case, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let selected = |text: &str| {
        let start = source.find(text).unwrap();
        SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(start + text.len()).unwrap(),
        )
        .unwrap()
    };
    for (text, branch, shape) in [
        (
            "{ method(value: infer Local): infer Local }",
            "typescript.conditional_right.signature",
            "typescript.pattern_type_shape.signature",
        ),
        (
            "{ selected: Local }",
            "typescript.conditional_consequence.signature",
            "typescript.source_type_shape.signature",
        ),
    ] {
        let span = selected(text);
        for label in [branch, shape] {
            assert_eq!(
                parsed
                    .facts()
                    .iter()
                    .filter(|fact| fact.span() == span && fact.syntax_kind().as_str() == label)
                    .count(),
                1,
                "one independent {label} witness"
            );
        }
    }
    let bindings = typescript_infer_bindings(parsed.facts(), &deadline()).unwrap();
    assert_eq!(bindings.len(), 2);
    let scopes = bindings
        .values()
        .map(|binding| binding.scope())
        .collect::<BTreeSet<_>>();
    assert_eq!(scopes.len(), 1);
    let output = analyze(
        &analyzer(&native, case),
        &request,
        &ExtensionSupport::default(),
    );
    let mut targets = BTreeSet::new();
    for (start, _) in source.match_indices("infer Local") {
        let name = SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(start + 6).unwrap(),
            u64::try_from(start + 11).unwrap(),
        )
        .unwrap();
        let definitions = output
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name)
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("the infer declaration retains its own type parameter")
        };
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|entity| entity.id == symbol && entity.kind == EntityKind::TypeParameter)
        );
        targets.insert(symbol);
    }
    assert_eq!(
        targets.len(),
        1,
        "repeated infer names share the exact conditional owner"
    );
}
