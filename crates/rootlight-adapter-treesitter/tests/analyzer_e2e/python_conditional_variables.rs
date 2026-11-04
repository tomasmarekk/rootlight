//! Check conditional module identity independently of execution and use binding.
//! All witnesses retain physical source coordinates and the lexical module owner.

use super::*;

const ORIGINAL: &[u8] = include_bytes!(
    "../../../rootlight-service/tests/fixtures/python-source-routing/fuzzy_operations.py.DISABLED.txt"
);
const CONDITIONAL_GAP: &str =
    "python-conditional-module-values-execution-definite-assignment-and-use-binding-unavailable";

fn output(bytes: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let case = LanguageCase {
        name: "python",
        path: "written.py",
        frontend: "written-source-regression",
        source: "",
        generated: false,
        body_before: "",
        body_after: "",
    };
    let fixture = Fixture::new(case, bytes);
    let budget = limits();
    let output = analyze(
        &analyzer(&provider, case),
        &request(&fixture.snapshot, &fixture.source, case, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    assert_eq!(
        output.document().files[0].byte_length,
        u64::try_from(bytes.len()).unwrap()
    );
    output
}

fn definition(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &[u8],
    name: &str,
    start: usize,
) -> SymbolId {
    let start = u64::try_from(start).unwrap();
    let end = start + u64::try_from(name.len()).unwrap();
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntax_kind == "python.conditional_module_variable_name.definition"
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1, "{name} has one written definition");
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("a written definition identifies its variable")
    };
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(variable.kind, EntityKind::Variable);
    assert_eq!(variable.canonical_name, name);
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module && Some(entity.id) == site.enclosing)
        .expect("conditional statements retain their module lexical owner");
    assert_eq!(
        variable.container,
        Some(rootlight_ir::ContainerRef::Entity(module.id))
    );
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(site.source.repository(), variable.repository);
    assert_eq!(site.source.generation(), variable.generation);
    assert_eq!(site.provenance, variable.provenance);
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Contains
            && edge.subject == RelationEndpoint::Entity(module.id)
            && edge.object == RelationEndpoint::Entity(symbol)
    }));
    symbol
}

#[test]
fn original_fuzzy_conditional_assignment_has_exact_module_definition() {
    assert_eq!(ORIGINAL.len(), 2933);
    assert_eq!(&ORIGINAL[484..488], b"abc1");
    let output = output(ORIGINAL);
    let document = output.document();
    definition(document, ORIGINAL, "abc1", 484);
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.detail == CONDITIONAL_GAP
            && gap.domain == FactDomain::Relations
            && gap.source.span().start_byte() == 484
            && gap.source.span().end_byte() == 502
    }));
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.domain == FactDomain::Entities
            && gap.source.span().start_byte() == 484
            && gap.source.span().end_byte() == 502
            && gap.detail.contains("identity-unavailable")
    }));
}

#[test]
fn conditional_family_keeps_module_ownership_without_requiring_a_runtime_guard() {
    let source = b"if ready:\n    first = 1\n    if nested:\n        inner = 2\nelif alternate:\n    second = 3\nelse:\n    final = 4\n";
    let output = output(source);
    for name in ["first", "inner", "second", "final"] {
        let start = source
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        definition(output.document(), source, name, start);
    }
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Variable)
            .count(),
        4
    );
    for domain in [FactDomain::Occurrences, FactDomain::Relations] {
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain && gap.detail == CONDITIONAL_GAP)
        );
    }
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities && gap.detail == CONDITIONAL_GAP)
    );
}

#[test]
fn conditional_uses_stay_unresolved_while_unrelated_direct_reads_remain_certified() {
    let source = b"if ready:\n    guarded = 1\nfirst = 2\nsecond = first + 3\nresult = guarded + 4\nguarded()\ncallback = lambda guarded: guarded\nitems = [guarded for guarded in []]\n";
    let output = output(source);
    let document = output.document();
    let guarded = definition(document, source, "guarded", 14);
    let read_start = u64::try_from(
        source
            .windows(9)
            .position(|part| part == b"first + 3")
            .unwrap(),
    )
    .unwrap();
    assert!(document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Reference
            && site.syntax_kind == "python.module_read.reference"
            && site.source.span().start_byte() == read_start
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
    let uses: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            matches!(
                site.role,
                OccurrenceRole::Reference | OccurrenceRole::Read | OccurrenceRole::CallSite
            ) && site.syntactic_text_hash == content_hash(b"guarded")
        })
        .collect();
    assert!(uses.len() >= 5);
    for site in uses {
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(!document.relations.iter().any(|edge| {
            matches!(
                edge.predicate,
                RelationPredicate::RefersTo | RelationPredicate::Calls
            ) && edge.subject == RelationEndpoint::Occurrence(site.id)
        }));
    }
    assert!(!document.relations.iter().any(|edge| {
        matches!(
            edge.predicate,
            RelationPredicate::RefersTo | RelationPredicate::Calls
        ) && edge.object == RelationEndpoint::Entity(guarded)
    }));
}

#[test]
fn competing_writes_and_other_scope_or_control_families_remain_explicit() {
    for source in [
        "if ready:\n    value = 1\nelse:\n    value = 2\n",
        "value = 0\nif ready:\n    value = 1\n",
        "if ready:\n    value = 1\nvalue += 2\n",
        "class Owner:\n    if ready:\n        value = 1\n",
        "def owner():\n    if ready:\n        value = 1\n",
        "while ready:\n    if nested:\n        value = 1\n",
        "try:\n    if ready:\n        value = 1\nfinally:\n    pass\n",
        "if ready:\n    left, right = pair\n",
        "if ready:\n    value: int = 1\n",
        "if ready:\n    value = other = 1\n",
        "if ready:\n    value = 1\nif broken\n    pass\n",
    ] {
        let output = output(source.as_bytes());
        assert!(
            !output.document().occurrences.iter().any(
                |site| site.syntax_kind == "python.conditional_module_variable_name.definition"
            ),
            "{source}"
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail.contains("binding")
                    || gap.reason == SkippedRegionReason::ParseError),
            "{source}"
        );
    }
}

#[test]
fn comments_strings_lambda_and_comprehension_binders_do_not_add_module_definitions() {
    let source = b"# if ready: fake = 1\ntext = 'if ready: fake = 2'\nif ready:\n    value = 1\n    callback = lambda formal: formal\n    items = [element for element in []]\n";
    let output = output(source);
    let document = output.document();
    for name in ["value", "callback", "items"] {
        let start = source
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        definition(document, source, name, start);
    }
    for name in ["fake", "formal", "element"] {
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
        );
    }
}
