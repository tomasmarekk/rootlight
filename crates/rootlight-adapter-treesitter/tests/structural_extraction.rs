//! Golden contracts for generic, bounded structural fact extraction.
//!
//! The fixtures exercise reviewed grammar packs through the public SDK boundary,
//! including CRLF, Unicode, recovery, included ranges, and incremental reuse.

use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::{
    AdapterError, AnalysisLimits, BatchThresholds, EncodingId, GenerationBoundSnapshot,
    IncludedRange, LanguageId, MemoryAdmissionPolicy, ParseOutput, ParseRequest, ResourceKind,
    SinkError, StreamLimits, SyntaxFact, SyntaxFactKind, execute_parse,
};
use rootlight_adapter_treesitter::{
    ParserSettings, ReuseStatus, RuntimeConfig, SourceEdit, TreeSitterProvider,
};
use rootlight_cancel::Cancellation;
use rootlight_ir::{CoverageStatus, IrLimits, SourceRef, SourceSpan};
use rootlight_vfs::{RelativePath, RepositoryRoot, SourceSnapshot};
use tempfile::{TempDir, tempdir_in};

const MAX_SOURCE_BYTES: usize = 1024 * 1024;

struct LanguageCase {
    name: &'static str,
    language: &'static str,
    source: &'static str,
}

const CASES: [LanguageCase; 14] = [
    LanguageCase {
        name: "structural.rs",
        language: "rust",
        source: include_str!("fixtures/structural/rust.rs"),
    },
    LanguageCase {
        name: "structural.py",
        language: "python",
        source: include_str!("fixtures/structural/python.py"),
    },
    LanguageCase {
        name: "structural.js",
        language: "javascript",
        source: include_str!("fixtures/structural/javascript.js"),
    },
    LanguageCase {
        name: "Structural.java",
        language: "java",
        source: include_str!("fixtures/structural/java.java"),
    },
    LanguageCase {
        name: "structural.go",
        language: "go",
        source: include_str!("fixtures/structural/go.go"),
    },
    LanguageCase {
        name: "structural.ts",
        language: "typescript",
        source: include_str!("fixtures/structural/typescript.ts"),
    },
    LanguageCase {
        name: "structural.c",
        language: "c",
        source: include_str!("fixtures/structural/c.c"),
    },
    LanguageCase {
        name: "structural.cpp",
        language: "cpp",
        source: include_str!("fixtures/structural/cpp.cpp"),
    },
    LanguageCase {
        name: "Structural.cs",
        language: "csharp",
        source: include_str!("fixtures/structural/csharp.cs"),
    },
    LanguageCase {
        name: "structural.kt",
        language: "kotlin",
        source: include_str!("fixtures/structural/kotlin.kt"),
    },
    LanguageCase {
        name: "structural.php",
        language: "php",
        source: include_str!("fixtures/structural/php.php"),
    },
    LanguageCase {
        name: "structural.lua",
        language: "lua",
        source: include_str!("fixtures/structural/lua_golden.lua"),
    },
    LanguageCase {
        name: "structural.rb",
        language: "ruby",
        source: include_str!("fixtures/structural/ruby.rb"),
    },
    LanguageCase {
        name: "structural.swift",
        language: "swift",
        source: include_str!("fixtures/structural/swift.swift"),
    },
];

#[test]
fn audited_crlf_unicode_fixtures_match_structural_goldens() {
    let provider = provider();
    let limits = limits(4096, 128);
    for case in &CASES {
        assert_audited_crlf_unicode_fixture(case, &provider, &limits);
    }
}

#[test]
fn python_crlf_unicode_fixture_matches_structural_golden() {
    let case = CASES
        .iter()
        .find(|case| case.language == "python")
        .expect("Python has an audited structural fixture");
    assert_audited_crlf_unicode_fixture(case, &provider(), &limits(4096, 128));
}

fn assert_audited_crlf_unicode_fixture(
    case: &LanguageCase,
    provider: &TreeSitterProvider,
    limits: &AnalysisLimits,
) {
    let bytes = crlf_bytes(case.source);
    let fixture = Fixture::new(case.name, &bytes);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        limits,
        case.language,
        Vec::new(),
    );
    let output = execute_parse(
        provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("reviewed structural fixture parses");

    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(output.diagnostics().is_empty());
    assert_eq!(label_counts(&output), golden_label_counts(case.language));
    assert_required_roles(&output, case.language);
    assert_parent_contract(output.facts());
    assert_role_precedence(output.facts());
    assert!(bytes.windows(2).any(|window| window == b"\r\n"));
    assert!(bytes.iter().any(|byte| !byte.is_ascii()));

    if case.language == "python" {
        assert_python_non_doc_string(&output, &bytes);
        assert_python_parameter_bindings(&output, &bytes);
    }
    if case.language == "java" {
        assert_java_annotation_element(&output, &bytes);
        assert_java_parameter_bindings(&output, &bytes);
    }
    if case.language == "lua" {
        let mut references = output
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == "lua.identifier.reference")
            .map(|fact| {
                let start = usize::try_from(fact.span().start_byte())
                    .expect("fixture span start fits the platform");
                let end = usize::try_from(fact.span().end_byte())
                    .expect("fixture span end fits the platform");
                &bytes[start..end]
            })
            .collect::<Vec<_>>();
        references.sort_unstable();
        assert_eq!(
            references,
            [b"M".as_slice(), b"M", b"dependency", b"require", b"value"]
        );
    }
}

#[test]
fn groovy_call_arguments_preserve_native_owner_and_grouping() {
    let source = "def inspect(values) {\nempty()\nouter(inner(1), 2)\nnamed(first: inner(3), second: 4, 5)\nspread(*values, 6)\nclosure(7) { item -> inner(item) }\nclosureOnly { 8 }\nmultiple { 9 } { 10 }\nmap([first: 11, second: 12])\ntrivia(/* ignored */ 13 /* ignored */, /* ignored */ 14)\nreceiver.fold(15)\n(factory())(16)\n}\n";
    let fixture = Fixture::new("arguments.groovy", source.as_bytes());
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "groovy",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(
        output.diagnostics().is_empty(),
        "{:?}",
        output.diagnostics()
    );
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert_parent_contract(output.facts());

    let facts: BTreeMap<_, _> = output
        .facts()
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect();
    let text = |fact: &SyntaxFact| {
        &source[usize::try_from(fact.span().start_byte()).unwrap()
            ..usize::try_from(fact.span().end_byte()).unwrap()]
    };
    let mut arguments: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for fact in output.facts() {
        let label = fact.syntax_kind().as_str();
        if !label.starts_with("groovy.argument_") {
            continue;
        }
        let mut parent = fact.parent();
        let owner = loop {
            let candidate = facts[&parent.expect("argument has a call owner")];
            if matches!(
                candidate.syntax_kind().as_str(),
                "groovy.implicit_call.scope" | "groovy.call.scope"
            ) {
                break candidate;
            }
            parent = candidate.parent();
        };
        assert_eq!(fact.span().start_byte(), owner.span().start_byte());
        arguments
            .entry(text(owner))
            .or_default()
            .push((label, text(fact)));
    }
    let positional = "groovy.argument_positional_prefix.expression";
    let named = "groovy.argument_named_prefix.expression";
    let spread = "groovy.argument_spread_prefix.expression";
    let closure = "groovy.argument_closure_prefix.expression";
    let expected = BTreeMap::from([
        (
            "outer(inner(1), 2)",
            vec![
                (positional, "outer(inner(1)"),
                (positional, "outer(inner(1), 2"),
            ],
        ),
        ("inner(1)", vec![(positional, "inner(1")]),
        (
            "named(first: inner(3), second: 4, 5)",
            vec![
                (named, "named(first: inner(3)"),
                (named, "named(first: inner(3), second: 4"),
                (positional, "named(first: inner(3), second: 4, 5"),
            ],
        ),
        ("inner(3)", vec![(positional, "inner(3")]),
        (
            "spread(*values, 6)",
            vec![
                (spread, "spread(*values"),
                (positional, "spread(*values, 6"),
            ],
        ),
        (
            "closure(7) { item -> inner(item) }",
            vec![
                (positional, "closure(7"),
                (closure, "closure(7) { item -> inner(item) }"),
            ],
        ),
        ("inner(item)", vec![(positional, "inner(item")]),
        ("closureOnly { 8 }", vec![(closure, "closureOnly { 8 }")]),
        (
            "multiple { 9 } { 10 }",
            vec![
                (closure, "multiple { 9 }"),
                (closure, "multiple { 9 } { 10 }"),
            ],
        ),
        (
            "map([first: 11, second: 12])",
            vec![(positional, "map([first: 11, second: 12]")],
        ),
        (
            "trivia(/* ignored */ 13 /* ignored */, /* ignored */ 14)",
            vec![
                (positional, "trivia(/* ignored */ 13"),
                (
                    positional,
                    "trivia(/* ignored */ 13 /* ignored */, /* ignored */ 14",
                ),
            ],
        ),
        ("receiver.fold(15)", vec![(positional, "receiver.fold(15")]),
        ("(factory())(16)", vec![(positional, "(factory())(16")]),
    ]);
    for values in arguments.values_mut() {
        values.sort_unstable_by_key(|(_, text)| text.len());
    }
    assert_eq!(arguments, expected);
    let empty = output.facts().iter().find(|fact| {
        fact.syntax_kind().as_str() == "groovy.implicit_call.scope" && text(fact) == "empty()"
    });
    assert!(
        empty.is_some(),
        "zero-argument calls retain their own scope"
    );
}

#[test]
fn ruby_method_signatures_preserve_headers_without_bodies() {
    let source = "class Café\r\n def ready\r\n  true\r\n end\r\n def self.build\r\n  new\r\n end\r\n def empty()\r\n  nil\r\n end\r\n def accept value, fallback = 1\r\n  value\r\n end\r\n def version = 1\r\n def self.label = 'ready'\r\n def combine(value) = value\r\n def -@\r\n  self\r\n end\r\nend\r\n";
    let fixture = Fixture::new("methods.rb", source.as_bytes());
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "ruby",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("Ruby method headers parse");
    assert!(output.diagnostics().is_empty());
    let headers = output
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str().ends_with(".signature"))
        .filter(|fact| fact.syntax_kind().as_str() != "ruby.class.signature")
        .map(|fact| {
            let start = usize::try_from(fact.span().start_byte()).expect("span start fits");
            let end = usize::try_from(fact.span().end_byte()).expect("span end fits");
            source.get(start..end).expect("header span is in source")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        headers,
        [
            "def ready",
            "def self.build",
            "def empty()",
            "def accept value, fallback = 1",
            "def version",
            "def self.label",
            "def combine(value)",
            "def -@",
        ]
    );
}

#[test]
fn ruby_class_signatures_include_inheritance_without_the_body() {
    const SOURCE: &[u8] =
        b"class Simple\n VALUE = 1\nend\nclass Child < Parent::Base\n VALUE = 2\nend\n";
    let fixture = Fixture::new("models.rb", SOURCE);
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "ruby",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("Ruby class headers parse");
    assert!(output.diagnostics().is_empty());
    let headers = output
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "ruby.class.signature")
        .map(|fact| {
            let start = usize::try_from(fact.span().start_byte()).expect("span start fits");
            let end = usize::try_from(fact.span().end_byte()).expect("span end fits");
            SOURCE.get(start..end).expect("header span is in source")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        headers,
        [b"class Simple".as_slice(), b"class Child < Parent::Base"]
    );
}

#[test]
fn cpp_ordinary_prototype_partial_view_cannot_donate_root_ownership() {
    let source = b"void outer() { int local(); }\n";
    let fixture = Fixture::new("partial.cpp", source);
    let limits = limits(4096, 128);
    let provider = provider();
    let range = IncludedRange::new(
        SourceSpan::new(fixture.snapshot.file(), 15, 27).unwrap(),
        LanguageId::new("cpp").unwrap(),
    );
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "cpp",
        vec![range],
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(output.diagnostics().is_empty());
    assert!(
        !output
            .facts()
            .iter()
            .any(|fact| fact.syntax_kind().as_str() == "cpp.function.declaration")
    );
}

#[test]
fn cpp_ordinary_prototype_keeps_native_function_classification() {
    const SOURCE: &[u8] = b"namespace test {\nconstexpr int makeValue();\n}\n";
    let fixture = Fixture::new("prototype.hpp", SOURCE);
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "cpp",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(output.diagnostics().is_empty());
    let functions: Vec<_> = output
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "cpp.function.declaration"
        })
        .collect();
    assert_eq!(functions.len(), 1);
    assert_eq!(
        (
            functions[0].span().start_byte(),
            functions[0].span().end_byte()
        ),
        (17, 43)
    );
}

#[test]
fn c_prototype_captures_distinguish_pointer_returns_from_pointer_variables() {
    const SOURCE: &[u8] = b"extern void flush_output(void);\nconst unsigned char **load_buffer(int count);\nlong (*dispatch)(long);\nlong counter;\n";
    let fixture = Fixture::new("declarations.h", SOURCE);
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(&fixture.snapshot, &fixture.source, &limits, "c", Vec::new());
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("C declarations parse");
    let functions = output
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == "c.function.declaration")
        .map(|fact| {
            let start = usize::try_from(fact.span().start_byte()).expect("span start fits");
            let end = usize::try_from(fact.span().end_byte()).expect("span end fits");
            SOURCE
                .get(start..end)
                .expect("declaration span is in source")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        functions,
        [
            b"extern void flush_output(void);".as_slice(),
            b"const unsigned char **load_buffer(int count);".as_slice(),
        ]
    );
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn rust_impl_scopes_parent_same_named_methods() {
    const SOURCE: &[u8] =
        b"struct A;\nstruct B;\nimpl A { fn same(&self) {} }\nimpl B { fn same(&self) {} }\n";
    let fixture = Fixture::new("impl-scopes.rs", SOURCE);
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("impl-scope fixture parses");
    let facts = output.facts();
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == "rust.impl.scope")
            .count(),
        2
    );
    let methods = facts
        .iter()
        .filter(|fact| {
            if fact.syntax_kind().as_str() != "rust.function.declaration" {
                return false;
            }
            let start = usize::try_from(fact.span().start_byte()).expect("span start fits");
            let end = usize::try_from(fact.span().end_byte()).expect("span end fits");
            SOURCE
                .get(start..end)
                .is_some_and(|text| text.starts_with(b"fn same"))
        })
        .collect::<Vec<_>>();
    assert_eq!(methods.len(), 2);
    for method in methods {
        let parent = method
            .parent()
            .and_then(|parent| facts.iter().find(|fact| fact.local_id() == parent))
            .expect("same-named method has a captured parent");
        assert_eq!(parent.syntax_kind().as_str(), "rust.impl.scope");
    }
}

#[test]
fn clean_and_incremental_extraction_are_logically_identical_for_every_family() {
    let limits = limits(4096, 128);
    let settings = ParserSettings::new(256).expect("test parser settings are valid");

    for case in CASES {
        let incremental_provider = provider();
        let initial_bytes = crlf_bytes(case.source);
        let fixture = Fixture::new(case.name, &initial_bytes);
        let initial_request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            case.language,
            Vec::new(),
        );
        let initial = incremental_provider
            .execute_with_previous(
                &initial_request,
                None,
                &[],
                settings,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .expect("initial parse succeeds");
        let previous = initial
            .previous()
            .expect("fixture tree fits the cache")
            .clone();

        let mut updated_bytes = initial_bytes.clone();
        updated_bytes.extend_from_slice(b"\r\n");
        let updated = fixture.rewrite(&updated_bytes);
        let updated_request = request(
            &updated.snapshot,
            &updated.source,
            &limits,
            case.language,
            Vec::new(),
        );
        let edit = SourceEdit::new(initial_bytes.len(), initial_bytes.len(), "\r\n")
            .expect("append edit is valid");
        let incremental = incremental_provider
            .execute_with_previous(
                &updated_request,
                Some(&previous),
                &[edit],
                settings,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .expect("incremental extraction succeeds");
        let clean_provider = provider();
        let clean = execute_parse(
            &clean_provider,
            &updated_request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("clean extraction succeeds");

        assert!(matches!(
            incremental.reuse_status(),
            ReuseStatus::Reused { .. }
        ));
        assert_eq!(incremental.output().facts(), clean.facts());
        assert_eq!(incremental.output().diagnostics(), clean.diagnostics());
    }
}

#[test]
fn malformed_input_preserves_facts_outside_recovery() {
    let source = b"fn good() {}\r\nfn broken( {\r\nfn later() {}\r\n";
    let fixture = Fixture::new("recovery.rs", source);
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("recovery output commits");

    assert_eq!(output.report().coverage().status(), CoverageStatus::Unknown);
    assert!(
        output
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code().as_str() == "syntax-error-recovery")
    );
    assert!(fact_texts(&output, source, "rust.identifier.definition").contains(&"good"));
}

#[test]
fn disjoint_included_ranges_never_emit_gap_facts() {
    let source = b"fn first() {}\r\nnot rust at all\r\nfn second() {}\r\n";
    let fixture = Fixture::new("ranges.rs", source);
    let first_end = b"fn first() {}\r\n".len();
    let second_start = source
        .windows(b"fn second".len())
        .position(|window| window == b"fn second")
        .expect("second function exists");
    let language = LanguageId::new("rust").expect("language is valid");
    let included = vec![
        IncludedRange::new(byte_span(&fixture, 0, first_end), language.clone()),
        IncludedRange::new(byte_span(&fixture, second_start, source.len()), language),
    ];
    let limits = limits(4096, 128);
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        included.clone(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("multi-range extraction succeeds");

    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert_eq!(
        output
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Root)
            .count(),
        2
    );
    assert!(output.facts().iter().all(|fact| {
        included.iter().any(|range| {
            fact.span().start_byte() >= range.span().start_byte()
                && fact.span().end_byte() <= range.span().end_byte()
        })
    }));
    assert_eq!(
        fact_texts(&output, source, "rust.identifier.definition"),
        vec!["first", "second"]
    );
}

#[test]
fn sink_fact_pressure_fails_before_partial_identity_commit() {
    let bytes = crlf_bytes(CASES[0].source);
    let fixture = Fixture::new("limited.rs", &bytes);
    let limits = fact_limited_limits();
    let provider = provider();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let required = provider
        .required_syntax_fact_count(&request, &deadline())
        .expect("identity demand preflight completes");
    let error = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("a partial declaration identity must not commit");

    assert_eq!(
        error,
        AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::RequiredSyntaxFacts,
            observed: required,
            limit: 4,
        })
    );
}

#[test]
fn fact_pressure_retains_late_entity_evidence_across_a_file() {
    let mut rust = b"fn noisy() {\n".to_vec();
    rust.extend_from_slice(b"    noise();\n".repeat(128).as_slice());
    rust.extend_from_slice(b"}\nenum LateRustSymbol { Value }\n");

    let mut python = b"def noisy():\n".to_vec();
    python.extend_from_slice(b"    noise()\n".repeat(128).as_slice());
    python.extend_from_slice(b"\nclass LatePythonSymbol:\n    pass\n");

    let mut c = b"int noisy(void) {\n".to_vec();
    c.extend_from_slice(b"    noise();\n".repeat(128).as_slice());
    c.extend_from_slice(b"    return 0;\n}\nint LateCSymbol(void) { return 0; }\n");

    let provider = provider();
    let full_limits = identity_closure_fact_limits(4096);
    for (name, language, source, label, symbol) in [
        (
            "late.rs",
            "rust",
            rust.as_slice(),
            "rust.type_identifier.definition",
            "LateRustSymbol",
        ),
        (
            "late.py",
            "python",
            python.as_slice(),
            "python.identifier.definition",
            "LatePythonSymbol",
        ),
        (
            "late.c",
            "c",
            c.as_slice(),
            "c.identifier.definition",
            "LateCSymbol",
        ),
    ] {
        let fixture = Fixture::new(name, source);
        let full_request = request(
            &fixture.snapshot,
            &fixture.source,
            &full_limits,
            language,
            Vec::new(),
        );
        let required = provider
            .required_syntax_fact_count(&full_request, &deadline())
            .unwrap();
        let limits = prioritized_fact_limits(required);
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            language,
            Vec::new(),
        );
        let output = execute_parse(
            &provider,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("fact-limited extraction commits prioritized entity evidence");

        assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
        assert!(
            output
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code().as_str() == "syntax-extraction-limit")
        );
        let definitions = fact_texts(&output, source, label);
        let retained = output
            .facts()
            .iter()
            .map(|fact| (fact.syntax_kind().as_str(), source_text(source, fact)))
            .collect::<Vec<_>>();
        assert!(
            definitions.contains(&symbol),
            "{language} omitted the late entity definition; retained {retained:?}"
        );
        assert!(output.facts().len() <= limits.syntax_stream().max_records());
    }
}

#[test]
fn fact_pressure_retains_declaration_identity_closure() {
    let mut rust = String::new();
    for index in 0..10 {
        rust.push_str(&format!(
            "fn early_{index}(value: usize) -> usize {{ value }}\n"
        ));
    }
    rust.push_str(
        "struct LateType;\n\
         impl LateType {\n\
             fn late_method(&self, value: usize) -> usize { value }\n\
         }\n",
    );
    let fixture = Fixture::new("identity-closure.rs", rust.as_bytes());
    let provider = provider();
    let full_limits = identity_closure_fact_limits(4096);
    let full_request = request(
        &fixture.snapshot,
        &fixture.source,
        &full_limits,
        "rust",
        Vec::new(),
    );
    let required = provider
        .required_syntax_fact_count(&full_request, &deadline())
        .unwrap();
    let full = execute_parse(
        &provider,
        &full_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert!(required < full.facts().len());
    let limits = identity_closure_fact_limits(required);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("fact-limited extraction commits identity closure");

    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert!(
        output
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code().as_str() == "syntax-extraction-limit")
    );
    assert_eq!(output.facts().len(), required);

    let facts_by_id = output
        .facts()
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let method = output
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == "rust.function.declaration"
                && source_text(rust.as_bytes(), fact).contains("fn late_method")
        })
        .expect("the late method declaration remains queryable");
    let mut ancestor = method
        .parent()
        .and_then(|parent| facts_by_id.get(&parent).copied());
    let impl_scope = loop {
        let fact = ancestor.expect("the late method retains its enclosing impl scope");
        if fact.syntax_kind().as_str() == "rust.impl.scope" {
            break fact;
        }
        ancestor = fact
            .parent()
            .and_then(|parent| facts_by_id.get(&parent).copied());
    };
    assert!(output.facts().iter().any(|fact| {
        fact.parent() == Some(impl_scope.local_id())
            && fact.syntax_kind().as_str() == "rust.impl_type.scope_type"
            && source_text(rust.as_bytes(), fact) == "LateType"
    }));
    assert!(output.facts().iter().any(|fact| {
        fact.parent() == Some(method.local_id())
            && fact.syntax_kind().as_str() == "rust.identifier.definition"
            && source_text(rust.as_bytes(), fact) == "late_method"
    }));
    assert!(output.facts().iter().any(|fact| {
        fact.parent() == Some(method.local_id())
            && fact.syntax_kind().as_str() == "rust.parameters.signature"
    }));
}

#[test]
fn required_fact_preflight_matches_the_transactional_identity_limit() {
    let mut rust = String::new();
    for index in 0..12 {
        rust.push_str(&format!(
            "fn required_{index}(value: usize) -> usize {{ value }}\n"
        ));
    }
    let fixture = Fixture::new("required-preflight.rs", rust.as_bytes());
    let provider = provider();
    let full_limits = limits(4096, 128);
    let full_request = request(
        &fixture.snapshot,
        &fixture.source,
        &full_limits,
        "rust",
        Vec::new(),
    );
    let required = provider
        .required_syntax_fact_count(&full_request, &deadline())
        .expect("identity preflight completes");
    assert!(required > 1);

    let bounded_limits = identity_closure_fact_limits(required - 1);
    let bounded_request = request(
        &fixture.snapshot,
        &fixture.source,
        &bounded_limits,
        "rust",
        Vec::new(),
    );
    let error = execute_parse(
        &provider,
        &bounded_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("one fewer record cannot preserve the identity closure");
    assert_eq!(
        error,
        AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::RequiredSyntaxFacts,
            observed: required,
            limit: required - 1,
        })
    );
}

#[test]
fn java_package_and_named_module_have_bounded_name_evidence() {
    let limits = limits(4096, 128);
    let cases: [(&str, &[u8], &str, &str); 2] = [
        (
            "Package.java",
            b"package com.example.rootlight;\r\nclass Package {}\r\n",
            "java.package.module",
            "com.example.rootlight",
        ),
        (
            "module-info.java",
            b"module com.example.rootlight {}\r\n",
            "java.module.module",
            "com.example.rootlight",
        ),
    ];

    for (name, source, module_label, expected_name) in cases {
        let fixture = Fixture::new(name, source);
        let provider = provider();
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            "java",
            Vec::new(),
        );
        let output = execute_parse(
            &provider,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("named Java module syntax parses");
        let module = output
            .facts()
            .iter()
            .find(|fact| fact.syntax_kind().as_str() == module_label)
            .expect("module container is extracted");
        let name_fact = output
            .facts()
            .iter()
            .find(|fact| {
                fact.parent() == Some(module.local_id())
                    && fact.syntax_kind().as_str() == "java.qualified_identifier.definition"
            })
            .expect("module name evidence is extracted");
        assert_eq!(source_text(source, name_fact), expected_name);
    }
}

#[test]
fn deep_and_wide_inputs_stop_at_bounds_and_leave_the_provider_reusable() {
    let provider = provider();
    let mut wide = String::new();
    for index in 0..2000 {
        wide.push_str(&format!("fn item_{index}() {{ item_{index}(); }}\n"));
    }
    let wide_fixture = Fixture::new("wide.rs", wide.as_bytes());
    let wide_limits = limits(256, 128);
    let wide_request = request(
        &wide_fixture.snapshot,
        &wide_fixture.source,
        &wide_limits,
        "rust",
        Vec::new(),
    );
    match execute_parse(
        &provider,
        &wide_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    ) {
        Ok(wide_output) => {
            assert_eq!(
                wide_output.report().coverage().status(),
                CoverageStatus::Bounded
            );
            assert!(wide_output.facts().is_empty());
            assert!(
                wide_output
                    .diagnostics()
                    .iter()
                    .any(|diagnostic| diagnostic.code().as_str() == "syntax-node-limit")
            );
            assert!(wide_output.report().resources().syntax_nodes() <= 256);
        }
        Err(AdapterError::ProviderFailed { code }) => {
            assert_eq!(code.as_str(), "syntax-node-parse-work-limit");
        }
        other => panic!("unexpected wide bounded-work outcome: {other:?}"),
    }
    assert_eq!(provider.stats().checked_out_parsers, 0);

    let mut deep = "fn deep() {".to_owned();
    deep.push_str(&"(".repeat(2000));
    deep.push('1');
    deep.push_str(&")".repeat(2000));
    deep.push_str("}\n");
    let deep_fixture = Fixture::new("deep.rs", deep.as_bytes());
    let deep_limits = limits(16_384, 16);
    let deep_request = request(
        &deep_fixture.snapshot,
        &deep_fixture.source,
        &deep_limits,
        "rust",
        Vec::new(),
    );
    match execute_parse(
        &provider,
        &deep_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    ) {
        Ok(deep_output) => {
            assert_eq!(
                deep_output.report().coverage().status(),
                CoverageStatus::Bounded
            );
            assert!(deep_output.facts().is_empty());
            assert!(
                deep_output
                    .diagnostics()
                    .iter()
                    .any(|diagnostic| diagnostic.code().as_str() == "syntax-depth-limit")
            );
            assert!(deep_output.report().resources().max_syntax_depth() <= 16);
        }
        Err(AdapterError::ProviderFailed { code }) => {
            assert_eq!(code.as_str(), "syntax-depth-parse-work-limit");
        }
        other => panic!("unexpected deep bounded-work outcome: {other:?}"),
    }
    assert_eq!(provider.stats().checked_out_parsers, 0);

    let cleanup = Fixture::new("cleanup.rs", b"fn cleanup() {}\n");
    let cleanup_limits = limits(4096, 128);
    let cleanup_request = request(
        &cleanup.snapshot,
        &cleanup.source,
        &cleanup_limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &cleanup_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("provider remains reusable after bounded stress");
    assert!(
        output
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Declaration)
    );
    assert!(output.facts().iter().all(|fact| {
        fact.span().file() == cleanup.source.span().file()
            && fact.span().end_byte() <= cleanup.source.span().end_byte()
    }));
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

fn golden_label_counts(language: &str) -> BTreeMap<String, usize> {
    let entries: &[(&str, usize)] = match language {
        "rust" => &[
            ("rust.block.scope", 1),
            ("rust.body.signature", 1),
            ("rust.direct_call.call", 1),
            ("rust.file.root", 1),
            ("rust.function.declaration", 1),
            ("rust.identifier.definition", 2),
            ("rust.let.signature", 1),
            ("rust.line_comment.documentation", 2),
            ("rust.local_variable.declaration", 1),
            ("rust.local_variable.definition", 1),
            ("rust.module.module", 1),
            ("rust.namespace_barrier.signature", 1),
            ("rust.parameter.declaration", 1),
            ("rust.parameter.definition", 1),
            ("rust.parameters.signature", 1),
            ("rust.path_name.reference", 2),
            ("rust.proof_context.signature", 1),
            ("rust.string.string", 1),
            ("rust.use.import", 1),
            ("rust.value.reference", 3),
        ],
        "python" => &[
            ("python.block.scope", 2),
            ("python.call.call", 1),
            ("python.class.declaration", 1),
            ("python.class_body.scope_type", 1),
            ("python.file.module", 1),
            ("python.function.declaration", 1),
            ("python.function_body.scope_type", 1),
            ("python.identifier.definition", 4),
            ("python.identifier.reference", 1),
            ("python.import.import", 1),
            ("python.import_binding.reference", 1),
            ("python.local_assignment_context.signature", 1),
            ("python.local_read.reference", 1),
            ("python.local_value_read.reference", 1),
            ("python.local_variable.declaration", 1),
            ("python.local_variable_name.definition", 1),
            ("python.module.root", 1),
            ("python.module_binding_context.signature", 1),
            ("python.parameter.declaration", 2),
            ("python.parameter_binding_context.signature", 1),
            ("python.parameter_body.reference", 1),
            ("python.parameters.signature", 1),
            ("python.plain_class.signature", 1),
            ("python.string.documentation", 3),
            ("python.string.string", 5),
            ("python.written_module_export.signature", 1),
            ("python.written_name_load.reference", 2),
            ("python.written_store.reference", 1),
        ],
        "javascript" => &[
            ("javascript.block.scope", 1),
            ("javascript.class.declaration", 1),
            ("javascript.comment.documentation", 2),
            ("javascript.file.module", 1),
            ("javascript.identifier.definition", 4),
            ("javascript.identifier.reference", 3),
            ("javascript.native_import.import", 1),
            ("javascript.import_binding.declaration", 1),
            ("javascript.import_default.signature", 1),
            ("javascript.import_source.signature", 1),
            ("javascript.member_call.call", 1),
            ("javascript.member_name.reference", 1),
            ("javascript.member_path.reference", 1),
            ("javascript.method.declaration", 1),
            ("javascript.method.scope", 1),
            ("javascript.parameter.declaration", 1),
            ("javascript.parameters.signature", 1),
            ("javascript.program.root", 1),
            ("javascript.property_identifier.definition", 1),
            ("javascript.string.string", 2),
            ("javascript.value_consumption.signature", 4),
            ("javascript.value_load_identifier.reference", 3),
            ("javascript.value_load_member.reference", 1),
            ("javascript.variable.declaration", 1),
        ],
        "java" => &[
            ("java.annotation.declaration", 1),
            ("java.annotation_element.declaration", 1),
            ("java.block.scope", 1),
            ("java.block_comment.documentation", 2),
            ("java.class.declaration", 1),
            ("java.identifier.definition", 7),
            ("java.identifier.reference", 5),
            ("java.import.import", 1),
            ("java.local_variable.declaration", 1),
            ("java.method.declaration", 1),
            ("java.package.module", 1),
            ("java.parameter.declaration", 1),
            ("java.parameters.signature", 2),
            ("java.program.root", 1),
            ("java.setter_binding_context.signature", 1),
            ("java.string.string", 1),
        ],
        "go" => &[
            ("go.block.scope", 1),
            ("go.call.call", 1),
            ("go.call_name.call_name", 1),
            ("go.comment.comment", 1),
            ("go.comment.documentation", 2),
            ("go.composite_formal_context.signature", 1),
            ("go.constant.declaration", 1),
            ("go.field_identifier.definition", 1),
            ("go.field_identifier.reference", 3),
            ("go.file.root", 1),
            ("go.identifier.definition", 3),
            ("go.identifier.reference", 5),
            ("go.import.import", 1),
            ("go.method.declaration", 1),
            ("go.package.module", 1),
            ("go.package_identifier.definition", 1),
            ("go.parameter.declaration", 1),
            ("go.parameters.signature", 1),
            ("go.raw_string.string", 1),
            ("go.string.string", 2),
            ("go.type.declaration", 1),
            ("go.type_identifier.definition", 1),
            ("go.type_identifier.reference", 4),
            ("go.unproven_call_formal.reference", 1),
            ("go.variable.declaration", 1),
        ],
        "typescript" => &[
            ("typescript.block.scope", 1),
            ("typescript.class.declaration", 1),
            ("typescript.class_header.signature", 1),
            ("typescript.comment.documentation", 1),
            ("typescript.file.module", 1),
            ("typescript.heritage_implemented_type.signature", 1),
            ("typescript.identifier.definition", 4),
            ("typescript.identifier.reference", 4),
            ("typescript.native_import.import", 1),
            ("typescript.import_binding.declaration", 1),
            ("typescript.import_source.signature", 1),
            ("typescript.import_specifier.signature", 1),
            ("typescript.import_name.signature", 1),
            ("typescript.interface.declaration", 1),
            ("typescript.interface_header.signature", 1),
            ("typescript.member_call.call", 1),
            ("typescript.member_name.reference", 1),
            ("typescript.member_path.reference", 1),
            ("typescript.method.declaration", 1),
            ("typescript.method.scope", 1),
            ("typescript.method_signature.declaration", 1),
            ("typescript.method_signature.scope", 1),
            ("typescript.named_interface_method.signature", 1),
            ("typescript.parameter.declaration", 2),
            ("typescript.parameters.signature", 2),
            ("typescript.program.root", 1),
            ("typescript.property_identifier.definition", 2),
            ("typescript.string.string", 2),
            ("typescript.template.string", 1),
            ("typescript.type_alias.declaration", 1),
            ("typescript.type_identifier.definition", 3),
            ("typescript.type_identifier.reference", 2),
            ("typescript.value_consumption.signature", 5),
            ("typescript.value_load_identifier.reference", 4),
            ("typescript.value_load_member.reference", 1),
            ("typescript.variable.declaration", 1),
        ],
        "c" => &[
            ("c.block.scope", 1),
            ("c.call.call", 1),
            ("c.call_name.call_name", 1),
            ("c.comment.documentation", 1),
            ("c.file.root", 1),
            ("c.formal_binding_context.signature", 1),
            ("c.function.declaration", 1),
            ("c.identifier.definition", 2),
            ("c.include.import", 1),
            ("c.include.module", 1),
            ("c.parameter.declaration", 1),
            ("c.parameters.signature", 1),
            ("c.string.string", 1),
            ("c.struct.declaration", 1),
            ("c.type_identifier.definition", 1),
            ("c.unproven_formal_value.reference", 1),
            ("c.unproven_variable.reference", 2),
        ],
        "cpp" => &[
            ("cpp.block.scope", 1),
            ("cpp.call.call", 1),
            ("cpp.call_name.call_name", 1),
            ("cpp.class.declaration", 1),
            ("cpp.comment.documentation", 1),
            ("cpp.cuda_owned_function.signature", 1),
            ("cpp.declaration_list.scope", 1),
            ("cpp.field_identifier.definition", 1),
            ("cpp.file.root", 1),
            ("cpp.file.signature", 1),
            ("cpp.function.declaration", 1),
            ("cpp.identifier.reference", 3),
            ("cpp.include.import", 1),
            ("cpp.namespace.module", 1),
            ("cpp.namespace_identifier.definition", 1),
            ("cpp.namespace_identifier.reference", 2),
            ("cpp.parameters.signature", 1),
            ("cpp.string.string", 1),
            ("cpp.type_identifier.definition", 1),
            ("cpp.type_identifier.reference", 2),
        ],
        "csharp" => &[
            ("csharp.block.scope", 1),
            ("csharp.call.call", 1),
            ("csharp.call_name.call_name", 1),
            ("csharp.class.declaration", 1),
            ("csharp.comment.documentation", 1),
            ("csharp.file.root", 1),
            ("csharp.file_namespace.module", 1),
            ("csharp.identifier.definition", 3),
            ("csharp.identifier.reference", 3),
            ("csharp.method.declaration", 1),
            ("csharp.parameter.declaration", 1),
            ("csharp.parameters.signature", 1),
            ("csharp.string.string", 1),
            ("csharp.unproven_formal.reference", 1),
            ("csharp.using.import", 1),
        ],
        "kotlin" => &[
            ("kotlin.block.scope", 1),
            ("kotlin.block_comment.documentation", 1),
            ("kotlin.call.call", 1),
            ("kotlin.class.declaration", 1),
            ("kotlin.class_body.scope", 1),
            ("kotlin.file.root", 1),
            ("kotlin.function.declaration", 1),
            ("kotlin.identifier.definition", 3),
            ("kotlin.identifier.reference", 7),
            ("kotlin.import.import", 1),
            ("kotlin.package.module", 1),
            ("kotlin.parameter.declaration", 1),
            ("kotlin.parameters.signature", 1),
            ("kotlin.qualified_identifier.definition", 1),
            ("kotlin.qualified_identifier.reference", 1),
            ("kotlin.string.string", 1),
        ],
        "php" => &[
            ("php.block.scope", 1),
            ("php.call.call", 1),
            ("php.call_name.call_name", 1),
            ("php.comment.documentation", 1),
            ("php.declaration_list.scope", 1),
            ("php.encapsed_string.string", 1),
            ("php.method.declaration", 1),
            ("php.name.definition", 2),
            ("php.name.reference", 7),
            ("php.namespace.module", 1),
            ("php.namespace_use.import", 1),
            ("php.parameters.signature", 1),
            ("php.program.root", 1),
            ("php.qualified_name.reference", 1),
            ("php.trait.declaration", 1),
            ("php.variable_name.reference", 2),
        ],
        "lua" => &[
            ("lua.block.scope", 1),
            ("lua.call.call", 2),
            ("lua.call_name.call_name", 2),
            ("lua.comment.documentation", 1),
            ("lua.file.module", 1),
            ("lua.file.root", 1),
            ("lua.file.scope", 1),
            ("lua.function.scope", 1),
            ("lua.identifier.definition", 3),
            ("lua.identifier.reference", 5),
            ("lua.local_binding.scope", 2),
            ("lua.method.declaration", 1),
            ("lua.parameter.declaration", 1),
            ("lua.parameters.signature", 1),
            ("lua.qualified_name.definition", 1),
            ("lua.string.string", 1),
            ("lua.variable.declaration", 2),
        ],
        "ruby" => &[
            ("ruby.file.root", 1),
            ("ruby.file.module", 1),
            ("ruby.file.scope", 1),
            ("ruby.block.scope", 4),
            ("ruby.namespace.declaration", 1),
            ("ruby.namespace.scope", 1),
            ("ruby.class.declaration", 1),
            ("ruby.class.scope", 1),
            ("ruby.class.signature", 1),
            ("ruby.method.declaration", 2),
            ("ruby.method.scope", 2),
            ("ruby.constant.declaration", 1),
            ("ruby.variable.declaration", 1),
            ("ruby.parameter.declaration", 3),
            ("ruby.method.signature", 2),
            ("ruby.identifier.definition", 9),
            ("ruby.identifier.reference", 8),
            ("ruby.call.call", 3),
            ("ruby.call_name.call_name", 3),
            ("ruby.comment.documentation", 2),
            ("ruby.string.string", 3),
        ],
        "swift" => &[
            ("swift.file.root", 1),
            ("swift.file.module", 1),
            ("swift.file.scope", 1),
            ("swift.actor.declaration", 1),
            ("swift.actor.scope", 1),
            ("swift.actor.signature", 1),
            ("swift.block.scope", 15),
            ("swift.call.call", 1),
            ("swift.class.declaration", 1),
            ("swift.class.scope", 1),
            ("swift.class.signature", 1),
            ("swift.comment.comment", 2),
            ("swift.comment.documentation", 1),
            ("swift.constant.declaration", 2),
            ("swift.constructor.declaration", 2),
            ("swift.constructor.scope", 1),
            ("swift.constructor.signature", 1),
            ("swift.enum.declaration", 1),
            ("swift.enum.scope", 1),
            ("swift.enum.signature", 1),
            ("swift.extension.scope", 1),
            ("swift.extension_header.scope_type", 1),
            ("swift.extension_target.scope_trait", 1),
            ("swift.function.declaration", 5),
            ("swift.function.scope", 5),
            ("swift.function.signature", 5),
            ("swift.identifier.definition", 21),
            ("swift.identifier.reference", 16),
            ("swift.import.import", 1),
            ("swift.method.declaration", 1),
            ("swift.method.scope", 1),
            ("swift.method.signature", 1),
            ("swift.parameter.declaration", 2),
            ("swift.property.declaration", 2),
            ("swift.protocol.declaration", 1),
            ("swift.protocol.scope", 1),
            ("swift.protocol.signature", 1),
            ("swift.string.string", 2),
            ("swift.struct.declaration", 1),
            ("swift.struct.scope", 1),
            ("swift.struct.signature", 1),
            ("swift.type_alias.declaration", 1),
            ("swift.variable.declaration", 1),
        ],
        _ => panic!("unexpected fixture language"),
    };
    entries
        .iter()
        .map(|(label, count)| ((*label).to_owned(), *count))
        .collect()
}

fn label_counts(output: &ParseOutput) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for fact in output.facts() {
        *counts
            .entry(fact.syntax_kind().as_str().to_owned())
            .or_insert(0) += 1;
    }
    counts
}

fn assert_required_roles(output: &ParseOutput, language: &str) {
    for kind in [
        SyntaxFactKind::Root,
        SyntaxFactKind::Module,
        SyntaxFactKind::Declaration,
        SyntaxFactKind::Signature,
        SyntaxFactKind::Scope,
        SyntaxFactKind::Occurrence,
        SyntaxFactKind::Comment,
        SyntaxFactKind::StringLiteral,
    ] {
        assert!(
            output.facts().iter().any(|fact| fact.kind() == kind),
            "fixture omitted required {kind:?} evidence"
        );
    }
    // Lua and Ruby module loading use ordinary calls, not import nodes.
    assert_eq!(
        output
            .facts()
            .iter()
            .any(|fact| fact.kind() == SyntaxFactKind::Import),
        !matches!(language, "lua" | "ruby")
    );
}

fn value_consumption_signature(fact: &SyntaxFact) -> Option<&'static str> {
    let (language, role) = fact.syntax_kind().as_str().split_once('.')?;
    if fact.kind() != SyntaxFactKind::Occurrence
        || !matches!(
            role,
            "value_load_identifier.reference"
                | "value_load_member.reference"
                | "value_load_element.reference"
                | "iteration_write_identifier.reference"
                | "iteration_write_member.reference"
                | "iteration_write_element.reference"
        )
    {
        return None;
    }
    match language {
        "javascript" => Some("javascript.value_consumption.signature"),
        "typescript" => Some("typescript.value_consumption.signature"),
        _ => None,
    }
}

fn assert_parent_contract(facts: &[SyntaxFact]) {
    let by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    for fact in facts {
        if let Some(parent_id) = fact.parent() {
            let parent = by_id.get(&parent_id).expect("parent identity resolves");
            if let Some(operation) = value_consumption_signature(fact) {
                assert_eq!(parent.kind(), SyntaxFactKind::Signature);
                assert_eq!(parent.syntax_kind().as_str(), operation);
            } else {
                assert!(
                    matches!(
                        parent.kind(),
                        SyntaxFactKind::Root
                            | SyntaxFactKind::Module
                            | SyntaxFactKind::Declaration
                            | SyntaxFactKind::Scope
                    ),
                    "{} has unexpected parent {}",
                    fact.syntax_kind().as_str(),
                    parent.syntax_kind().as_str()
                );
            }
            assert!(parent.span().start_byte() <= fact.span().start_byte());
            assert!(parent.span().end_byte() >= fact.span().end_byte());
            assert_eq!(fact.depth(), parent.depth() + 1);
        } else {
            assert_eq!(fact.kind(), SyntaxFactKind::Root);
            assert_eq!(fact.depth(), 0);
        }
    }
    for fact in facts.iter().filter(|fact| {
        fact.kind() == SyntaxFactKind::Signature
            || fact.syntax_kind().as_str().ends_with(".definition")
    }) {
        let parent = by_id
            .get(&fact.parent().expect("name/signature has a parent"))
            .expect("name/signature parent resolves");
        if fact.kind() == SyntaxFactKind::Signature {
            if matches!(
                fact.syntax_kind().as_str(),
                "javascript.value_consumption.signature" | "typescript.value_consumption.signature"
            ) {
                assert!(facts.iter().any(|child| {
                    child.parent() == Some(fact.local_id())
                        && value_consumption_signature(child) == Some(fact.syntax_kind().as_str())
                }));
                continue;
            }
            if fact.syntax_kind().as_str() == "cpp.file.signature" {
                assert_eq!(parent.kind(), SyntaxFactKind::Root);
                assert_eq!(parent.syntax_kind().as_str(), "cpp.file.root");
                assert_eq!(parent.span(), fact.span());
                continue;
            }
            if fact.syntax_kind().as_str() == "cpp.cuda_owned_function.signature" {
                assert_eq!(parent.kind(), SyntaxFactKind::Declaration);
                assert_eq!(parent.syntax_kind().as_str(), "cpp.function.declaration");
                assert!(facts.iter().any(|parameters| {
                    parameters.syntax_kind().as_str() == "cpp.parameters.signature"
                        && parameters.parent() == fact.parent()
                        && fact.span().start_byte() <= parameters.span().start_byte()
                        && parameters.span().end_byte() <= fact.span().end_byte()
                }));
                continue;
            }
            if matches!(
                fact.syntax_kind().as_str(),
                "rust.proof_context.signature" | "rust.namespace_barrier.signature"
            ) {
                assert_eq!(parent.kind(), SyntaxFactKind::Root);
                assert_eq!(parent.syntax_kind().as_str(), "rust.file.root");
                if fact.syntax_kind().as_str() == "rust.proof_context.signature" {
                    assert_eq!(parent.span(), fact.span());
                }
                continue;
            }
            if fact.syntax_kind().as_str() == "python.module_binding_context.signature" {
                assert_eq!(parent.kind(), SyntaxFactKind::Module);
                assert_eq!(parent.syntax_kind().as_str(), "python.file.module");
                assert_eq!(parent.span(), fact.span());
                assert_eq!(fact.span().start_byte(), 0);
                continue;
            }
            if fact.syntax_kind().as_str() == "python.parameter_binding_context.signature" {
                assert_eq!(parent.kind(), SyntaxFactKind::Declaration);
                assert_eq!(parent.syntax_kind().as_str(), "python.function.declaration");
                assert_eq!(parent.span(), fact.span());
                continue;
            }
            if fact.syntax_kind().as_str() == "python.assignment_binding_unavailable.signature" {
                assert_eq!(parent.kind(), SyntaxFactKind::Scope);
                assert_eq!(parent.syntax_kind().as_str(), "python.block.scope");
                continue;
            }
            let python_body_owner = match fact.syntax_kind().as_str() {
                "python.class_body.scope_type" => Some("python.class.declaration"),
                "python.function_body.scope_type" => Some("python.function.declaration"),
                _ => None,
            };
            if let Some(owner_label) = python_body_owner {
                assert_eq!(parent.kind(), SyntaxFactKind::Scope);
                assert_eq!(parent.syntax_kind().as_str(), "python.block.scope");
                assert_eq!(parent.span(), fact.span());
                let owner = by_id[&parent.parent().expect("Python block has a declaration")];
                assert_eq!(owner.kind(), SyntaxFactKind::Declaration);
                assert_eq!(owner.syntax_kind().as_str(), owner_label);
                continue;
            }
            if matches!(
                fact.syntax_kind().as_str(),
                "groovy.value_read.expression" | "groovy.value_write.expression"
            ) {
                assert!(
                    facts
                        .iter()
                        .any(|reference| reference.syntax_kind().as_str()
                            == "groovy.identifier.reference"
                            && reference.span() == fact.span()
                            && reference.parent() == fact.parent()),
                    "value context must share the exact source and lexical parent of its reference"
                );
                continue;
            }
            if matches!(
                fact.syntax_kind().as_str(),
                "groovy.argument_positional_prefix.expression"
                    | "groovy.argument_named_prefix.expression"
                    | "groovy.argument_spread_prefix.expression"
                    | "groovy.argument_closure_prefix.expression"
            ) {
                assert_eq!(parent.kind(), SyntaxFactKind::Scope);
                assert!(matches!(
                    parent.syntax_kind().as_str(),
                    "groovy.implicit_call.scope" | "groovy.call.scope"
                ));
                assert_eq!(parent.span().start_byte(), fact.span().start_byte());
                continue;
            }
            if matches!(
                fact.syntax_kind().as_str().split_once('.'),
                Some(("javascript" | "typescript", label)) if label.starts_with("import_")
            ) {
                // Module paths and foreign names belong to the import statement,
                // not necessarily to a locally declared binding.
                assert!(facts.iter().any(|import| {
                    import.kind() == SyntaxFactKind::Import
                        && import
                            .syntax_kind()
                            .as_str()
                            .ends_with(".native_import.import")
                        && import.span().start_byte() <= fact.span().start_byte()
                        && import.span().end_byte() >= fact.span().end_byte()
                }));
                continue;
            }
            let scope_kind = match fact.syntax_kind().as_str() {
                "rust.let.signature" | "rust.body.signature" => Some("rust.block.scope"),
                "swift.extension_header.scope_type" | "swift.extension_target.scope_trait" => {
                    Some("swift.extension.scope")
                }
                "rust.impl_type.scope_type" | "rust.impl_trait.scope_trait" => {
                    Some("rust.impl.scope")
                }
                _ => None,
            };
            if let Some(scope_kind) = scope_kind {
                assert_eq!(parent.kind(), SyntaxFactKind::Scope);
                assert_eq!(parent.syntax_kind().as_str(), scope_kind);
                if fact.syntax_kind().as_str() == "rust.body.signature" {
                    assert_eq!(parent.span(), fact.span());
                }
            } else {
                assert_eq!(
                    parent.kind(),
                    SyntaxFactKind::Declaration,
                    "{} at {:?} has parent {}",
                    fact.syntax_kind().as_str(),
                    fact.span(),
                    parent.syntax_kind().as_str()
                );
            }
        } else {
            assert!(matches!(
                parent.kind(),
                SyntaxFactKind::Declaration | SyntaxFactKind::Module
            ));
        }
    }
}

fn assert_role_precedence(facts: &[SyntaxFact]) {
    for definition in facts
        .iter()
        .filter(|fact| fact.syntax_kind().as_str().ends_with(".definition"))
    {
        for candidate in facts.iter().filter(|candidate| {
            candidate.span() == definition.span()
                && candidate.syntax_kind().as_str().ends_with(".reference")
        }) {
            assert!(
                matches!(
                    (
                        definition.syntax_kind().as_str(),
                        candidate.syntax_kind().as_str()
                    ),
                    (
                        "python.local_variable_name.definition",
                        "python.written_store.reference"
                    )
                ),
                "{} and {} overlap at {:?}",
                definition.syntax_kind().as_str(),
                candidate.syntax_kind().as_str(),
                definition.span()
            );
        }
    }
    for documentation in facts
        .iter()
        .filter(|fact| fact.syntax_kind().as_str().ends_with(".documentation"))
    {
        assert!(!facts.iter().any(|candidate| {
            candidate.span() == documentation.span()
                && candidate.syntax_kind().as_str().ends_with(".comment")
        }));
    }
}

fn assert_python_non_doc_string(output: &ParseOutput, source: &[u8]) {
    let target = "\"a standalone string is not documentation\"";
    let fact = output
        .facts()
        .iter()
        .find(|fact| source_text(source, fact) == target)
        .expect("standalone string is extracted");
    assert_eq!(fact.kind(), SyntaxFactKind::StringLiteral);
    assert!(!fact.syntax_kind().as_str().ends_with(".documentation"));
}

fn assert_python_parameter_bindings(output: &ParseOutput, source: &[u8]) {
    let spans = |label| {
        let mut values = output
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == label)
            .map(|fact| {
                (
                    fact.span().start_byte(),
                    fact.span().end_byte(),
                    source_text(source, fact),
                )
            })
            .collect::<Vec<_>>();
        values.sort_unstable();
        values
    };
    // These are independently written CRLF byte witnesses, including the
    // Unicode module documentation before the method's formal binders.
    assert_eq!(
        spans("python.parameter.declaration"),
        [(115, 119, "self"), (121, 125, "name")]
    );
    assert_eq!(
        spans("python.identifier.definition"),
        [
            (57, 64, "Greeter"),
            (109, 114, "greet"),
            (115, 119, "self"),
            (121, 125, "name"),
        ]
    );
    let body_references = spans("python.parameter_body.reference");
    assert_eq!(body_references, [(211, 215, "name")]);
    assert_eq!(spans("python.import_binding.reference"), [(45, 47, "os")]);
    assert_eq!(spans("python.identifier.reference"), [(205, 210, "print")]);
    let exports = spans("python.written_module_export.signature");
    assert_eq!(exports, spans("python.class.declaration"));
    assert_eq!(
        exports.first().map(|(low, high, _)| (*low, *high)),
        Some((51, 289))
    );
    assert_eq!(
        spans("python.local_variable_name.definition"),
        [(176, 180, "text")]
    );
    assert_eq!(
        spans("python.written_store.reference"),
        [(176, 180, "text")]
    );
    assert_eq!(spans("python.local_read.reference"), [(285, 289, "text")]);
    assert_eq!(
        spans("python.local_value_read.reference"),
        [(285, 289, "text")]
    );
}

fn assert_java_parameter_bindings(output: &ParseOutput, source: &[u8]) {
    let spans = |label| {
        let mut values = output
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == label)
            .map(|fact| {
                (
                    fact.span().start_byte(),
                    fact.span().end_byte(),
                    source_text(source, fact),
                )
            })
            .collect::<Vec<_>>();
        values.sort_unstable();
        values
    };
    // The authored name is narrower than its retained type-bearing formal.
    // The later body use stays a reference at its independent physical span.
    assert_eq!(
        spans("java.parameter.declaration"),
        [(196, 207, "String name")]
    );
    assert_eq!(
        spans("java.identifier.definition"),
        [
            (8, 12, "demo"),
            (91, 97, "Marker"),
            (147, 152, "value"),
            (168, 175, "Greeter"),
            (190, 195, "greet"),
            (203, 207, "name"),
            (227, 231, "text"),
        ]
    );
    let references = spans("java.identifier.reference");
    assert!(references.contains(&(264, 268, "name")));
    let mut written = references
        .iter()
        .map(|reference| reference.2)
        .collect::<Vec<_>>();
    written.sort_unstable();
    assert_eq!(written, ["List", "java", "name", "text", "util"]);
}

fn assert_java_annotation_element(output: &ParseOutput, source: &[u8]) {
    let element = output
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == "java.annotation_element.declaration")
        .expect("annotation element declaration is extracted");
    let by_id = output
        .facts()
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let children = output
        .facts()
        .iter()
        .filter(|fact| fact.parent() == Some(element.local_id()))
        .collect::<Vec<_>>();
    assert!(children.iter().any(|fact| {
        fact.syntax_kind().as_str() == "java.identifier.definition"
            && source_text(source, fact) == "value"
    }));
    assert!(children.iter().any(|fact| {
        fact.syntax_kind().as_str() == "java.parameters.signature"
            && source_text(source, fact) == "("
    }));
    assert!(by_id.contains_key(&element.local_id()));
}

fn fact_texts<'a>(output: &ParseOutput, source: &'a [u8], label: &str) -> Vec<&'a str> {
    output
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == label)
        .map(|fact| source_text(source, fact))
        .collect()
}

fn source_text<'a>(source: &'a [u8], fact: &SyntaxFact) -> &'a str {
    let start = usize::try_from(fact.span().start_byte()).expect("fixture offset fits");
    let end = usize::try_from(fact.span().end_byte()).expect("fixture offset fits");
    std::str::from_utf8(&source[start..end]).expect("fixture span is UTF-8")
}

fn crlf_bytes(source: &str) -> Vec<u8> {
    source.replace('\n', "\r\n").into_bytes()
}

fn provider() -> TreeSitterProvider {
    let settings = ParserSettings::new(256).expect("settings are bounded");
    let config = RuntimeConfig::new(
        MAX_SOURCE_BYTES,
        16_384,
        128,
        32,
        64,
        1,
        16 * 1024 * 1024,
        settings,
    )
    .expect("runtime config is valid");
    TreeSitterProvider::new(config).expect("audited provider initializes")
}

fn limits(max_nodes: usize, max_depth: usize) -> AnalysisLimits {
    let batch = BatchThresholds::new(64, 64 * 1024, 8, 4096).expect("batch limits are valid");
    let stream = StreamLimits::new(64, 4096, 4 * 1024 * 1024, 64, 64 * 1024, 128 * 1024, batch)
        .expect("stream limits are valid");
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        max_nodes,
        max_depth,
        32,
        8 * 1024 * 1024,
        stream.clone(),
        stream,
        IrLimits::default(),
    )
    .expect("analysis limits are valid")
}

fn fact_limited_limits() -> AnalysisLimits {
    let syntax_batch =
        BatchThresholds::new(2, 4096, 2, 1024).expect("syntax batch limits are valid");
    let syntax = StreamLimits::new(4, 4, 16 * 1024, 4, 4096, 4096, syntax_batch)
        .expect("syntax stream limits are valid");
    let ir_batch = BatchThresholds::new(8, 4096, 2, 1024).expect("IR batch limits are valid");
    let ir = StreamLimits::new(8, 32, 32 * 1024, 8, 8192, 8192, ir_batch)
        .expect("IR stream limits are valid");
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        4096,
        128,
        32,
        8 * 1024 * 1024,
        syntax,
        ir,
        IrLimits::default(),
    )
    .expect("analysis limits are valid")
}

fn prioritized_fact_limits(required_facts: usize) -> AnalysisLimits {
    let syntax_batch =
        BatchThresholds::new(4, 16 * 1024, 2, 1024).expect("syntax batch limits are valid");
    let syntax = StreamLimits::new(
        required_facts.div_ceil(4) + 1,
        required_facts + 1,
        128 * 1024,
        4,
        4096,
        8192,
        syntax_batch,
    )
    .expect("syntax stream limits are valid");
    let ir_batch = BatchThresholds::new(16, 16 * 1024, 2, 1024).expect("IR batch limits are valid");
    let ir = StreamLimits::new(8, 128, 256 * 1024, 8, 8192, 8192, ir_batch)
        .expect("IR stream limits are valid");
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        4096,
        128,
        32,
        8 * 1024 * 1024,
        syntax,
        ir,
        IrLimits::default(),
    )
    .expect("analysis limits are valid")
}

fn identity_closure_fact_limits(maximum_syntax_records: usize) -> AnalysisLimits {
    let syntax_batch = BatchThresholds::new(maximum_syntax_records.min(128), 128 * 1024, 4, 4096)
        .expect("syntax batch limits are valid");
    let syntax = StreamLimits::new(
        64,
        maximum_syntax_records,
        4 * 1024 * 1024,
        16,
        64 * 1024,
        128 * 1024,
        syntax_batch,
    )
    .expect("syntax stream limits are valid");
    let ir_batch =
        BatchThresholds::new(128, 1024 * 1024, 16, 64 * 1024).expect("IR batch limits are valid");
    let ir = StreamLimits::new(
        8192,
        4096,
        16 * 1024 * 1024,
        128,
        1024 * 1024,
        4 * 1024 * 1024,
        ir_batch,
    )
    .expect("IR stream limits are valid");
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        4096,
        128,
        32,
        8 * 1024 * 1024,
        syntax,
        ir,
        IrLimits::default(),
    )
    .expect("analysis limits are valid")
}

fn request<'a>(
    snapshot: &'a SourceSnapshot,
    source: &SourceRef,
    limits: &'a AnalysisLimits,
    language: &str,
    included_ranges: Vec<IncludedRange>,
) -> ParseRequest<'a> {
    ParseRequest::new(
        GenerationBoundSnapshot::new(snapshot, source).expect("snapshot binds"),
        LanguageId::new(language).expect("language is valid"),
        EncodingId::new("utf-8").expect("encoding is valid"),
        included_ranges,
        limits,
    )
    .expect("parse request is valid")
}

fn deadline() -> Cancellation {
    Cancellation::with_deadline(
        Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline is representable"),
    )
}

fn byte_span(fixture: &Fixture, start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(
        fixture.snapshot.file(),
        u64::try_from(start).expect("fixture offset fits"),
        u64::try_from(end).expect("fixture offset fits"),
    )
    .expect("fixture span is ordered")
}

struct Fixture {
    temporary: Arc<TempDir>,
    relative: RelativePath,
    snapshot: SourceSnapshot,
    source: SourceRef,
}

impl Fixture {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let current = std::env::current_dir().expect("current directory exists");
        let temporary =
            Arc::new(tempdir_in(current).expect("local temporary directory is available"));
        fs::write(temporary.path().join(name), bytes).expect("fixture source is written");
        let relative = RelativePath::parse(Path::new(name)).expect("fixture path is valid");
        let (snapshot, source) = capture(&temporary, &relative);
        Self {
            temporary,
            relative,
            snapshot,
            source,
        }
    }

    fn rewrite(&self, bytes: &[u8]) -> Self {
        fs::write(self.temporary.path().join(self.relative.as_str()), bytes)
            .expect("updated fixture source is written");
        let (snapshot, source) = capture(&self.temporary, &self.relative);
        Self {
            temporary: Arc::clone(&self.temporary),
            relative: self.relative.clone(),
            snapshot,
            source,
        }
    }
}

fn capture(temporary: &TempDir, relative: &RelativePath) -> (SourceSnapshot, SourceRef) {
    let repository_id = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
        .parse()
        .expect("repository identity parses");
    let repository =
        RepositoryRoot::open(repository_id, temporary.path()).expect("temporary root opens");
    let snapshot = repository
        .snapshot(relative, MAX_SOURCE_BYTES as u64)
        .expect("fixture snapshot is stable");
    let end = u64::try_from(snapshot.content().len()).expect("fixture length fits");
    let source = SourceRef::new(
        repository_id,
        "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
            .parse()
            .expect("generation identity parses"),
        SourceSpan::new(snapshot.file(), 0, end).expect("full span is ordered"),
        snapshot.content_hash(),
        None,
    );
    (snapshot, source)
}
