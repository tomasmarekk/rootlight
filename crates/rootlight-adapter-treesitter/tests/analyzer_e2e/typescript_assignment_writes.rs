//! Object assignment targets use existing lexical bindings instead of new declarations.
//! A source-qualified Write remains distinct from its same-span name Reference.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
};
use rootlight_ir::NormalizedIrDocument;

const ASSIGNMENT: &str = "typescript.assignment_write.signature";
const PATTERN: &str = "typescript.assignment_write_pattern.signature";
const WRITE: &str = "typescript.destructuring_assignment.write";
const GAP: &str = "typescript-destructuring-assignment-write-unavailable";

fn case(tsx: bool) -> LanguageCase {
    LanguageCase {
        path: if tsx {
            "src/writes.tsx"
        } else {
            "src/writes.ts"
        },
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}
fn input<'a>(
    fixture: &'a Fixture,
    selected: LanguageCase,
    encoding: &str,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        EncodingId::new(encoding).unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}
fn frame(bytes: &[u8], encoding: &str, tsx: bool) -> (Fixture, ParseOutput, AnalysisOutput) {
    let native = Arc::new(provider());
    let selected = case(tsx);
    let fixture = Fixture::new(selected, bytes);
    let budget = limits();
    let request = input(&fixture, selected, encoding, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, selected),
        &request,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (fixture, parsed, output)
}
fn replay(fixture: &Fixture, parsed: &ParseOutput, facts: Vec<SyntaxFact>) -> AnalysisOutput {
    let native = provider();
    let mock = MockParseProvider::new(
        native.capabilities().clone(),
        facts,
        parsed.diagnostics().to_vec(),
        parsed.report().coverage().clone(),
    )
    .with_syntax_nodes(parsed.report().resources().syntax_nodes() + 1);
    let frontend = TreeSitterAnalyzer::new(
        Arc::new(mock),
        producer_identity(),
        language(case(false)),
        case(false).frontend,
        content_hash(BINARY_SEED),
    )
    .unwrap();
    let budget = limits();
    let output = analyze(
        &frontend,
        &input(fixture, case(false), "utf-8", &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    output
}
fn writes(document: &NormalizedIrDocument) -> Vec<&rootlight_ir::OccurrenceRecord> {
    document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Write && site.syntax_kind == WRITE)
        .collect()
}
fn assert_pair(document: &NormalizedIrDocument, write: &rootlight_ir::OccurrenceRecord) {
    let OccurrenceTarget::Resolved { symbol } = write.target else {
        panic!("Write has its existing binding")
    };
    let target = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert!(matches!(
        target.kind,
        EntityKind::Parameter | EntityKind::Variable
    ));
    let own = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.target == write.target)
        .collect::<Vec<_>>();
    assert_eq!(own.len(), 1);
    let references = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
        .collect::<Vec<_>>();
    assert_eq!(references.len(), 1);
    let reference = references[0];
    assert_eq!(reference.syntax_kind, "typescript.identifier.reference");
    assert_eq!(reference.target, write.target);
    assert_eq!(reference.enclosing, write.enclosing);
    assert_eq!(reference.syntactic_text_hash, write.syntactic_text_hash);
    assert_ne!(reference.id, write.id);
    assert_eq!(write.confidence, reference.confidence);
    assert_eq!(write.provenance, reference.provenance);
    assert_eq!(
        write.evidence.derivation,
        [rootlight_ir::FactRef::Entity(symbol)]
    );
    let assignment = write.evidence.source.as_ref().unwrap();
    assert_eq!(assignment.content_hash(), write.source.content_hash());
    assert!(assignment.span().start_byte() < write.source.span().start_byte());
    assert!(write.source.span().end_byte() < assignment.span().end_byte());
    for (site, predicate, evidence) in [
        (
            write,
            RelationPredicate::Writes,
            write.evidence.source.as_ref(),
        ),
        (
            reference,
            RelationPredicate::RefersTo,
            Some(&reference.source),
        ),
    ] {
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id) && edge.predicate == predicate
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].object, RelationEndpoint::Entity(symbol));
        assert_eq!(edges[0].evidence.source.as_ref(), evidence);
        assert_eq!(edges[0].provenance, write.provenance);
        assert_eq!(edges[0].confidence, write.confidence);
    }
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == GAP && gap.source == *assignment)
    );
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Definition && site.source == write.source)
    );
    assert!(!document.entities.iter().any(|entity| {
        entity.kind == EntityKind::Field
            && entity.evidence.source.as_ref().is_some_and(|source| {
                source.span().start_byte() >= assignment.span().start_byte()
                    && source.span().end_byte() <= assignment.span().end_byte()
            })
    }));
}

#[test]
fn original_arrow_property_and_method_bodies_write_optional_parameter_and_mutable_let() {
    let source = "function createBundleRenderer(){return {renderToString:(context?: Object|undefined,cb?:any)=>{if(typeof context==='function'){cb=context;context={}}let promise;if(!cb){;({promise,cb}=createPromiseCallback())}run(context).catch(err=>cb(err)).then(app=>{if(app){cb(null,app)}});return promise}}} function createRenderer(){return {renderToString(component:Component,context?:any,cb?:any):Promise<string>{if(typeof context==='function'){cb=context;context={}}if(context){templateRenderer.bindRenderFns(context)}let promise;if(!cb){;({promise,cb}=createPromiseCallback())}let result='';const write=createWriteFunction(text=>{result+=text;return false},cb);try{render(component,write,context,err=>cb(err))}catch(err){cb(err)}return promise}}}";
    for tsx in [false, true] {
        let (fixture, parsed, output) = frame(source.as_bytes(), "utf-8", tsx);
        let records = writes(output.document());
        assert_eq!(records.len(), 4);
        for write in records {
            assert_pair(output.document(), write);
        }
        let baseline = replay(
            &fixture,
            &parsed,
            parsed
                .facts()
                .iter()
                .filter(|fact| !matches!(fact.syntax_kind().as_str(), ASSIGNMENT | PATTERN))
                .cloned()
                .collect(),
        );
        assert_eq!(baseline.document().entities, output.document().entities);
        let definitions = |document: &NormalizedIrDocument| {
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            definitions(baseline.document()),
            definitions(output.document())
        );
        let calls = |document: &NormalizedIrDocument| {
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(calls(baseline.document()), calls(output.document()));
        for write in writes(output.document()) {
            let old = baseline
                .document()
                .occurrences
                .iter()
                .find(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
                .unwrap();
            let new = output
                .document()
                .occurrences
                .iter()
                .find(|site| site.role == OccurrenceRole::Reference && site.source == write.source)
                .unwrap();
            assert_eq!(old.enclosing, new.enclosing);
            assert_eq!(old.syntax_kind, new.syntax_kind);
            assert_eq!(old.syntactic_text_hash, new.syntactic_text_hash);
            assert_eq!(old.evidence, new.evidence);
            assert_ne!(old.id, new.id);
        }
    }
}

#[test]
fn sibling_arrows_and_nested_block_shadowing_select_actual_source_definitions() {
    let source = "function outer(){return {first:(cb?:any)=>{let promise;({promise,cb}=incoming);return promise},second:(cb?:any)=>{let promise;{let promise;({promise,cb}=incoming)}return promise}}}";
    let (_, _, output) = frame(source.as_bytes(), "utf-8", false);
    let records = writes(output.document());
    assert_eq!(records.len(), 4);
    for write in records {
        assert_pair(output.document(), write);
    }
    let start = source.rfind("({promise,cb}").unwrap() + 2;
    let write = writes(output.document())
        .into_iter()
        .find(|site| site.source.span().start_byte() == u64::try_from(start).unwrap())
        .unwrap();
    let own = output
        .document()
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Definition && site.target == write.target)
        .unwrap();
    assert_eq!(
        own.source.span().start_byte(),
        u64::try_from(source.rfind("let promise").unwrap() + 4).unwrap()
    );
}

#[test]
fn unsupported_or_unproved_targets_keep_a_full_assignment_effect_gap() {
    for source in [
        "function f(){({promise,cb}=incoming)}",
        "function f(cb?:any){let promise;{({promise,cb}=incoming);let promise}}",
        "function f(cb?:any){let promise;let promise;({promise,cb}=incoming)}",
        "function f(cb?:any){let promise;eval(code);({promise,cb}=incoming)}",
        "function f(cb?:any){let promise;with(source){({promise,cb}=incoming)}}",
        "function f(cb?:any){let promise;(()=>{({promise,cb}=incoming)})()}",
        "function f(cb?:any){const promise=source;({promise,cb}=incoming)}",
        "function f(cb=defaultValue){let promise;({promise,cb}=incoming)}",
        "function f(...cb:any[]){let promise;({promise,cb}=incoming)}",
        "function f(cb?:any){let promise;({promise=defaultValue,cb}=incoming)}",
        "function f(cb?:any){let promise;({value:promise,cb}=incoming)}",
        "function f(cb?:any){let promise;({value:object.member,cb}=incoming)}",
        r"function f(cb?:any){let promise;({\u0070romise,cb}=incoming)}",
    ] {
        let (_, _, output) = frame(source.as_bytes(), "utf-8", false);
        assert!(writes(output.document()).is_empty(), "{source}");
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == GAP),
            "{source}"
        );
    }
}

#[test]
fn malformed_markers_and_unproved_native_definition_or_scope_cannot_publish_write_pairs() {
    let source = "function f(cb?:any){let promise;if(!cb){({promise,cb}=incoming)}}";
    let (fixture, parsed, baseline) = frame(source.as_bytes(), "utf-8", false);
    assert_eq!(writes(baseline.document()).len(), 2);
    for label in [ASSIGNMENT, PATTERN] {
        let target = parsed
            .facts()
            .iter()
            .find(|fact| fact.syntax_kind().as_str() == label)
            .unwrap();
        for fault in ["missing", "duplicate", "parent", "kind", "depth", "span"] {
            let mut facts = parsed.facts().to_vec();
            if fault == "missing" {
                facts.retain(|fact| fact.local_id() != target.local_id())
            } else if fault == "duplicate" {
                facts.push(SyntaxFact::new(
                    facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1,
                    target.parent(),
                    target.kind(),
                    target.span(),
                    target.depth(),
                    target.syntax_kind().clone(),
                ))
            } else {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == target.local_id())
                    .unwrap() = SyntaxFact::new(
                    target.local_id(),
                    if fault == "parent" {
                        None
                    } else {
                        target.parent()
                    },
                    if fault == "kind" {
                        SyntaxFactKind::Occurrence
                    } else {
                        target.kind()
                    },
                    if fault == "span" {
                        SourceSpan::new(
                            target.span().file(),
                            target.span().start_byte(),
                            target.span().end_byte() - 1,
                        )
                        .unwrap()
                    } else {
                        target.span()
                    },
                    if fault == "depth" {
                        target.depth() + 1
                    } else {
                        target.depth()
                    },
                    target.syntax_kind().clone(),
                );
            }
            let output = replay(&fixture, &parsed, facts);
            assert!(writes(output.document()).is_empty(), "{label} {fault}");
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == GAP),
                "{label} {fault}"
            );
        }
    }
    let parameter_start = u64::try_from(source.find("cb?").unwrap()).unwrap();
    let parameter = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                && fact.span().start_byte() == parameter_start
        })
        .unwrap();
    let output = replay(
        &fixture,
        &parsed,
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.local_id() != parameter.local_id())
            .cloned()
            .collect(),
    );
    assert!(writes(output.document()).is_empty());
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == GAP)
    );
}

#[test]
fn utf16_prefix_edits_artifact_replay_and_exact_raw_fact_floor_preserve_complete_pairs() {
    for prefix in ["", "// λ😀\r\n"] {
        for encoding in ["utf-8", "utf-16le", "utf-16be"] {
            let text =
                format!("{prefix}function f(cb?:any){{let promise;({{promise,cb}}=incoming)}}\r\n");
            let bytes = match encoding {
                "utf-8" => [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
                "utf-16le" => std::iter::once(0xfeff)
                    .chain(text.encode_utf16())
                    .flat_map(u16::to_le_bytes)
                    .collect(),
                "utf-16be" => std::iter::once(0xfeff)
                    .chain(text.encode_utf16())
                    .flat_map(u16::to_be_bytes)
                    .collect(),
                _ => unreachable!(),
            };
            let (fixture, _, output) = frame(&bytes, encoding, false);
            assert_eq!(
                writes(output.document()).len(),
                2,
                "encoding={encoding} prefix={prefix:?} gaps={:?}",
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .map(|gap| (&gap.detail, gap.reason, gap.source.span()))
                    .collect::<Vec<_>>()
            );
            for write in writes(output.document()) {
                assert_pair(output.document(), write);
            }
            let native = Arc::new(provider());
            let frontend = analyzer(&native, case(false));
            let budget = limits();
            let required = native
                .required_syntax_fact_count(
                    &input(&fixture, case(false), encoding, &budget).to_parse_request(),
                    &deadline(),
                )
                .unwrap();
            let exact = limits_with_syntax_records(required);
            let request = input(&fixture, case(false), encoding, &exact);
            let floored = execute_parse(
                native.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let pattern = floored
                .facts()
                .iter()
                .find(|fact| fact.syntax_kind().as_str() == PATTERN)
                .unwrap();
            let target_references = floored
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.reference"
                        && fact.span().start_byte() > pattern.span().start_byte()
                        && fact.span().end_byte() < pattern.span().end_byte()
                })
                .collect::<Vec<_>>();
            assert_eq!(
                target_references.len(),
                2,
                "exact floor must retain both target References: encoding={encoding} prefix={prefix:?}"
            );
            let (indexed, artifact) = frontend
                .analyze_and_capture(
                    &request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            assert_eq!(
                writes(indexed.document()).len(),
                2,
                "exact floor: encoding={encoding} prefix={prefix:?} required={required} gaps={:?}",
                indexed
                    .document()
                    .skipped_regions
                    .iter()
                    .map(|gap| (&gap.detail, gap.reason, gap.source.span()))
                    .collect::<Vec<_>>()
            );
            assert_eq!(artifact.syntax_fact_count(), required);
            assert_eq!(
                artifact.required_syntax_fact_count(&deadline()).unwrap(),
                required,
                "provider and retained-artifact mandatory facts must agree: encoding={encoding} prefix={prefix:?}"
            );
            assert_eq!(
                indexed.document(),
                frontend
                    .analyze_from_artifact(
                        &request,
                        &artifact,
                        ExtensionSupport::default(),
                        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                        &deadline()
                    )
                    .unwrap()
                    .document()
            );
            let short = limits_with_syntax_records(required - 1);
            assert!(matches!(
                frontend
                    .prepare_artifact(&input(&fixture, case(false), encoding, &short), &deadline()),
                Err(AdapterError::Sink(SinkError::StreamLimit {
                    resource: ResourceKind::RequiredSyntaxFacts,
                    ..
                }))
            ));
            let physical = |position| {
                u64::try_from(if encoding == "utf-8" {
                    3 + position
                } else {
                    2 + text[..position].encode_utf16().count() * 2
                })
                .unwrap()
            };
            let start = text.find("{promise,cb}").unwrap();
            let write = writes(indexed.document())
                .into_iter()
                .find(|site| site.syntactic_text_hash == content_hash(b"promise"))
                .unwrap();
            assert_eq!(write.source.span().start_byte(), physical(start + 1));
            assert_eq!(
                write.evidence.source.as_ref().unwrap().span().start_byte(),
                physical(start)
            );
            let cancel = deadline();
            cancel.cancel(CancellationReason::ClientRequest);
            assert!(matches!(
                frontend.analyze_from_artifact(
                    &request,
                    &artifact,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &cancel
                ),
                Err(AdapterError::Cancelled { .. })
            ));
        }
    }
}

#[test]
fn occurrence_and_relation_refusals_never_publish_half_of_a_write_pair() {
    let text = "function f(cb?:any){let promise;({promise,cb}=incoming)}";
    let (fixture, _, baseline) = frame(text.as_bytes(), "utf-8", false);
    assert_eq!(writes(baseline.document()).len(), 2);
    for occurrences in [true, false] {
        let base = limits();
        let mut ir = base.ir().clone();
        if occurrences {
            ir.max_occurrences = baseline.document().occurrences.len() - 1
        } else {
            ir.max_relations = baseline.document().relations.len() - 1
        }
        let limited = AnalysisLimits::new(
            base.max_source_bytes(),
            base.max_syntax_nodes(),
            base.max_syntax_depth(),
            base.max_embedded_ranges(),
            base.max_reported_memory_bytes(),
            base.syntax_stream().clone(),
            base.ir_stream().clone(),
            ir,
        )
        .unwrap();
        let native = Arc::new(provider());
        let frontend = analyzer(&native, case(false));
        let request = input(&fixture, case(false), "utf-8", &limited);
        assert!(matches!(
            frontend.analyze_and_capture(
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline()
            ),
            Err(AdapterError::Sink(SinkError::StreamLimit { .. }))
        ));
    }
}
