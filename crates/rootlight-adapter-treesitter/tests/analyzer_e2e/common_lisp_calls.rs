//! Native Common Lisp call joins retain exact written source and conservative gaps.
//! Complete licensed sources distinguish local calls from unproved outer operators.

use super::*;
use rootlight_ir::FactRef;

const ORIGINAL: &[u8] = include_bytes!("../fixtures/common_lisp/eliza-pm.lisp");
const SIMPLE: &[u8] = include_bytes!("../fixtures/common_lisp/simple.lisp");
const CASE: LanguageCase = LanguageCase {
    name: "common-lisp",
    path: "src/calls.lisp",
    frontend: "tree-sitter-commonlisp-0.4.1",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn native(source: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CASE, source);
    let budget = limits();
    let result = analyze(
        &analyzer(&provider, CASE),
        &request(&fixture.snapshot, &fixture.source, CASE, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(result.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        result
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.detail == "common-lisp-reader-and-runtime-binding-unavailable" })
    );
    result
}

fn function(result: &AnalysisOutput, name: &str) -> SymbolId {
    let found: Vec<_> = result
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
        .collect();
    assert_eq!(found.len(), 1, "function {name}");
    found[0].id
}

fn assert_call(result: &AnalysisOutput, caller: &str, target: &str, start: u64, end: u64) {
    let caller = function(result, caller);
    let target = function(result, target);
    let sites: Vec<_> = result
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    let barriers: Vec<_> = result
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail.contains("context") || gap.detail.contains("unsupported"))
        .map(|gap| (&gap.detail, gap.source.span()))
        .collect();
    assert_eq!(
        sites.len(),
        1,
        "operator at {start}..{end}: {sites:?}; barriers: {barriers:?}"
    );
    let site = sites[0];
    assert_eq!(site.enclosing, Some(caller));
    assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
    assert_eq!(site.source.span().start_byte(), start);
    assert_eq!(site.source.span().end_byte(), end);
    assert!(result.document().skipped_regions.iter().all(|gap| {
        gap.source.span() != site.source.span()
            || gap.detail != "common-lisp-call-position-or-target-unavailable"
    }));
    let calls: Vec<_> = result
        .document()
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Calls
                && relation.subject == RelationEndpoint::Entity(caller)
                && relation.object == RelationEndpoint::Entity(target)
                && relation.evidence.source.as_ref() == Some(&site.source)
        })
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].subject, RelationEndpoint::Entity(caller));
    assert_eq!(calls[0].object, RelationEndpoint::Entity(target));
    assert_eq!(calls[0].evidence.source.as_ref(), Some(&site.source));
    for parent in [
        FactRef::Entity(caller),
        FactRef::Entity(target),
        FactRef::Fact(site.id),
    ] {
        assert!(calls[0].evidence.derivation.contains(&parent));
    }
}

fn assert_no_calls(source: &str) {
    let output = native(source.as_bytes());
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .all(|site| site.role != OccurrenceRole::CallSite),
        "{source}"
    );
    assert!(
        output
            .document()
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls),
        "{source}"
    );
}

#[test]
fn common_lisp_calls_preserve_original_unknown_ancestor_gap() {
    assert_eq!(ORIGINAL.len(), 671);
    assert_eq!(ORIGINAL.get(356..371), Some(b"use-eliza-rules".as_slice()));
    let output = native(ORIGINAL);
    assert!(
        output
            .document()
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
    assert!(output.document().occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Reference
            && site.source.span().start_byte() == 356
            && site.source.span().end_byte() == 371
            && matches!(site.target, OccurrenceTarget::Unresolved { .. })
    }));
    assert!(output.document().skipped_regions.iter().any(|gap| {
        gap.detail == "common-lisp-call-position-or-target-unavailable"
            && gap.source.span().start_byte() == 356
            && gap.source.span().end_byte() == 371
    }));
    for (name, start, end) in [
        ("eliza", 238, 243),
        ("use-eliza-rules", 394, 409),
        ("input", 411, 416),
    ] {
        let definitions: Vec<_> = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        assert_eq!(definitions.len(), 1, "original definition {name}");
        assert!(output.document().entities.iter().any(|entity| {
            entity.canonical_name == name
                && definitions[0].target == OccurrenceTarget::Resolved { symbol: entity.id }
        }));
    }
    assert!(output.document().occurrences.iter().all(|site| {
        site.role != OccurrenceRole::Definition || site.source.span().start_byte() != 356
    }));
    let caller = function(&output, "eliza");
    let callee = function(&output, "use-eliza-rules");
    assert!(output.document().relations.iter().all(|relation| {
        relation.predicate != RelationPredicate::Contains
            || relation.subject != RelationEndpoint::Entity(callee)
            || relation.object != RelationEndpoint::Entity(caller)
    }));
    for site in &output.document().occurrences {
        assert_eq!(site.source.content_hash(), content_hash(ORIGINAL));
    }
}

#[test]
fn common_lisp_calls_original_direct_function_bodies_have_exact_targets() {
    assert_eq!(SIMPLE.len(), 3938);
    assert_eq!(SIMPLE.get(337..343), Some(b"one-of".as_slice()));
    let output = native(SIMPLE);
    for (caller, target, start, end) in [
        ("Article", "one-of", 337, 343),
        ("Noun", "one-of", 379, 385),
        ("rewrites", "rule-rhs", 1946, 1954),
    ] {
        assert_call(&output, caller, target, start, end);
    }
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .all(|site| { site.source.content_hash() == content_hash(SIMPLE) })
    );
}

#[test]
fn common_lisp_calls_nested_operands_require_local_function_ancestors() {
    let source =
        "(defun target () 1)\n(defun pass (value) value)\n(defun caller () (pass (target)))\n";
    let output = native(source.as_bytes());
    let start = u64::try_from(source.rfind("target").unwrap()).unwrap();
    assert_call(&output, "caller", "target", start, start + 6);
    let start = u64::try_from(source.rfind("pass").unwrap()).unwrap();
    assert_call(&output, "caller", "pass", start, start + 4);
    assert_no_calls("(defun target () 1)\n(defun caller () (unavailable (target)))\n");
}

#[test]
fn common_lisp_calls_keep_plain_spelling_and_function_namespace() {
    for body in [
        "(Target nil)",
        "(LOOP (Target nil))",
        "(loop ; body\n (Target nil))",
        "(cl:progn (Target nil))",
    ] {
        let source = format!("(defun Target (set) set)\n(defun Caller (Target) {body})\n");
        let start = u64::try_from(source.rfind("Target").unwrap()).unwrap();
        assert_call(
            &native(source.as_bytes()),
            "Caller",
            "Target",
            start,
            start + 6,
        );
    }
}

#[test]
fn common_lisp_calls_refuse_data_and_local_macro_or_function_bindings() {
    for body in [
        "'(target)",
        "`(target)",
        "#'(lambda () (target))",
        "(quote (target))",
        "(loop for target in '(1) do (target))",
        "(flet ((target () 2)) (target))",
        "(labels ((target () 2)) (target))",
        "(macrolet ((target () 2)) (target))",
        "(symbol-macrolet ((value 2)) (target))",
        "(cond (target 1))",
        "(cl:cond (target 1))",
        "(case value ((target) 1))",
        "(setf (target) 1)",
        "(multiple-value-setq (target value) (values 1 2))",
        "(the (target) value)",
        r#"(with-simple-restart (target "continue") 2)"#,
        "(check-type value (target))",
        "(assert t ((target)))",
        "(restart-case (target) (resume () (target)))",
        "(handler-bind ((error (target))) (target))",
        "(unknown-macro (target))",
        "(cl:unknown-macro (target))",
        "(λmacro (target))",
        "(unknown#macro (target))",
        "(with-hash-table-iterator (target table) (target))",
        "(with-package-iterator (target '(user) :internal) (target))",
    ] {
        assert_no_calls(&format!("(defun target () 1)\n(defun caller () {body})\n"));
    }
}

#[test]
fn common_lisp_calls_refuse_hidden_or_ambiguous_written_targets() {
    for context in [
        "(defun TARGET () 2)",
        "(setf (readtable-case *readtable*) :preserve)",
        "(setq *readtable* (copy-readtable))",
        "(setq cl:*package* (find-package :other))",
        "(defgeneric target ())",
        "(defmethod target () 2)",
        "(defmacro target () 2)",
        "(define-compiler-macro target () 2)",
        "(define-modify-macro target () identity)",
        "(defun |target| () 2)",
        "(defun user:target () 2)",
        "(in-package :other)",
        "(defpackage :other (:use :cl))",
        "#+feature (defun target () 2)",
        "#.(defun target () 2)",
    ] {
        assert_no_calls(&format!(
            "(defun target () 1)\n{context}\n(defun caller () (target))\n"
        ));
    }
    assert_no_calls("(defun target () 1)\n(defun caller () (target))\n(");
    assert_no_calls("(defun target () 1)\n(defun caller () (user:target))\n");
    assert_no_calls("(defun Target () 1)\n(defun caller () (tArGeT))\n");
}

#[test]
fn common_lisp_calls_withhold_bindings_after_bounded_extraction() {
    let provider = Arc::new(provider());
    let source = format!(
        "(defun target () 1)\n(defun caller () (target) {})\n",
        "value ".repeat(100)
    );
    let fixture = Fixture::new(CASE, source.as_bytes());
    let budget = limits_with_syntax_records(48);
    let output = analyze(
        &analyzer(&provider, CASE),
        &request(&fixture.snapshot, &fixture.source, CASE, &budget),
        &ExtensionSupport::default(),
    );
    assert_ne!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        output
            .document()
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .all(|site| site.role != OccurrenceRole::CallSite)
    );
}

#[test]
fn common_lisp_calls_prepared_replay_rebinds_generation_and_cancellation_is_atomic() {
    let fixture = Fixture::new(CASE, SIMPLE);
    let (analyzer, parser) = counting_analyzer(CASE, ParseTestBehavior::Native);
    let budget = limits();
    let input = request(&fixture.snapshot, &fixture.source, CASE, &budget);
    let artifact = analyzer.prepare_artifact(&input, &deadline()).unwrap();
    let successor = fixture.next_generation();
    let next = request(&successor.snapshot, &successor.source, CASE, &budget);
    let replayed = analyzer
        .analyze_prepared_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(parser.invocations.load(Ordering::Relaxed), 1);
    let clean = analyze(&analyzer, &next, &ExtensionSupport::default());
    assert_eq!(replayed.document(), clean.document());
    assert_call(&replayed, "Article", "one-of", 337, 343);
    assert!(
        replayed
            .document()
            .occurrences
            .iter()
            .all(|site| { site.source.generation() == successor.source.generation() })
    );
    let cancelled = Cancellation::new();
    assert!(cancelled.cancel(CancellationReason::ClientRequest));
    assert!(matches!(
        analyzer.analyze_prepared_artifact(
            &next,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancelled,
        ),
        Err(AdapterError::Cancelled { .. })
    ));
}
