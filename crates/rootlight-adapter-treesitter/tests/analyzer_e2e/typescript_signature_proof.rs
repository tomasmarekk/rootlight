//! Native TypeScript callable ownership proof for the original Vue nextTick file.
//! Gap diagnostics precede the desired owner assertions so a failing baseline
//! retains source-backed evidence without accepting its current gap count.
//! Public lambda labels combine callable types and runtime arrows; physical
//! header containment distinguishes those roles only in these fixtures.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, FactRef, LexicalEvidenceKind, NormalizedIrDocument};

const ORIGINAL: &[u8] = include_bytes!("../fixtures/typescript_signature_proof/next-tick.ts");
const BEFORE: &str = "function stable(value: number) { return value }\n";
const AFTER: &str =
    "function stable(value: number) { consume((inner: number) => inner); return value }\n";
const COMPETING: &str = concat!(
    "function competing(value: number) { return value }\n",
    "function competing(value: number) { return value + 1 }\n",
);

fn case() -> LanguageCase {
    LanguageCase {
        path: "src/core/util/next-tick.ts",
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn frame(bytes: &[u8]) -> (Fixture, ParseOutput, AnalysisOutput) {
    let provider = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let fixture = Fixture::new(case(), bytes);
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(), &budget);
    let parsed = execute_parse(
        provider.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&provider, case()),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.snapshot.content(), bytes);
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (fixture, parsed, output)
}

fn text(source: &str, span: SourceSpan) -> &str {
    &source[usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()]
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn named_functions<'a>(parsed: &'a ParseOutput, source: &str, name: &str) -> Vec<&'a SyntaxFact> {
    let prefix = format!("function {name}(");
    let generic_prefix = format!("function {name}<");
    parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.function.declaration" | "typescript.function_signature.declaration"
                )
                && (text(source, fact.span()).starts_with(&prefix)
                    || text(source, fact.span()).starts_with(&generic_prefix))
        })
        .collect()
}

fn outer_header<'a>(parsed: &'a ParseOutput, owner: &SyntaxFact) -> &'a SyntaxFact {
    parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                && contains(owner.span(), fact.span())
        })
        .min_by_key(|fact| fact.span().start_byte())
        .expect("a native named callable retains its outer formal list")
}

fn ancestors(fact: &SyntaxFact, parsed: &ParseOutput) -> Vec<u64> {
    let mut chain = Vec::new();
    let mut parent = fact.parent();
    while let Some(id) = parent {
        assert!(!chain.contains(&id), "native parent chain must be acyclic");
        chain.push(id);
        parent = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .expect("native parent exists")
            .parent();
    }
    chain
}

fn assert_gap_joins(parsed: &ParseOutput, output: &AnalysisOutput) {
    for gap in output
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "stable-scope-identity-unavailable")
    {
        assert_eq!(
            gap.source.content_hash(),
            output.document().files[0].content_hash
        );
        assert!(
            parsed.facts().iter().any(|fact| {
                fact.kind() == SyntaxFactKind::Declaration && fact.span() == gap.source.span()
            }),
            "every observed identity gap joins an exact physical native declaration: {gap:?}"
        );
    }
}

fn owner<'a>(
    document: &'a NormalizedIrDocument,
    native: &SyntaxFact,
) -> &'a rootlight_ir::EntityRecord {
    document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Function
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == native.span())
        })
        .expect("native named function retains its exact source-owned entity")
}

fn signature(output: &AnalysisOutput, symbol: SymbolId) -> (String, SourceSpan) {
    let signatures = output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (lexical.kind() == LexicalEvidenceKind::Signature
                && lexical.subject() == FactRef::Entity(symbol))
            .then(|| {
                assert!(!lexical.is_truncated());
                (
                    lexical.text().to_owned(),
                    envelope.evidence.source.as_ref().unwrap().span(),
                )
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 1, "one exact authored outer signature");
    signatures.into_iter().next().unwrap()
}

fn definition(document: &NormalizedIrDocument, span: SourceSpan) -> &rootlight_ir::EntityRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == span)
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one exact written binder definition at {span:?}"
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("a retained definition resolves to its written entity")
    };
    document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap()
}

fn no_runtime_certainty(output: &AnalysisOutput) {
    assert!(!output.document().relations.iter().any(|edge| matches!(
        edge.predicate,
        RelationPredicate::Calls | RelationPredicate::DispatchCandidate
    )));
    assert!(!output.document().entities.iter().any(|entity| {
        entity.kind == EntityKind::Closure
            || (entity.kind == EntityKind::Function && entity.canonical_name == "<anonymous>")
    }));
}

#[test]
fn original_next_tick_owners_keep_outer_signatures_and_written_binders() {
    assert_eq!(ORIGINAL.len(), 4_046);
    assert_eq!(
        ORIGINAL
            .windows(2)
            .filter(|bytes| *bytes == b"\r\n")
            .count(),
        117
    );
    let source = std::str::from_utf8(ORIGINAL).unwrap();
    let (fixture, parsed, output) = frame(ORIGINAL);
    assert_gap_joins(&parsed, &output);
    let functions = named_functions(&parsed, source, "nextTick");
    assert_eq!(
        functions.len(),
        4,
        "four actual native nextTick declarations"
    );
    let zero = functions
        .iter()
        .find(|fact| text(source, outer_header(&parsed, fact).span()) == "()")
        .unwrap();
    assert_eq!(
        signature(&output, owner(output.document(), zero).id).0,
        "()"
    );
    let owners = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "nextTick")
        .collect::<Vec<_>>();
    assert_eq!(
        owners.len(),
        4,
        "distinct overloads and implementation must survive"
    );
    assert_eq!(
        owners
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
            .len(),
        4
    );
    let mut headers = BTreeSet::new();
    let mut binders = BTreeSet::new();
    let mut binder_names = BTreeSet::new();
    for native in functions {
        let entity = owner(output.document(), native);
        let header = outer_header(&parsed, native);
        let written = signature(&output, entity.id);
        assert_eq!(
            written,
            (text(source, header.span()).to_owned(), header.span())
        );
        headers.insert(written.0);
        let scopes = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.syntax_kind().as_str() == "typescript.lambda.scope"
                    && contains(native.span(), fact.span())
            })
            .collect::<Vec<_>>();
        for binder in parsed.facts().iter().filter(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && contains(native.span(), fact.span())
                && matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.parameter.declaration" | "typescript.type_parameter.declaration"
                )
        }) {
            let retained = definition(output.document(), binder.span());
            assert_eq!(
                retained.kind,
                if binder.syntax_kind().as_str() == "typescript.type_parameter.declaration" {
                    EntityKind::TypeParameter
                } else {
                    EntityKind::Parameter
                }
            );
            assert!(
                binders.insert(retained.id),
                "distinct native binder scopes retain distinct symbols"
            );
            binder_names.insert(retained.canonical_name.as_str());
            if !scopes
                .iter()
                .any(|scope| contains(scope.span(), binder.span()))
            {
                assert_eq!(retained.container, Some(ContainerRef::Entity(entity.id)));
            }
            assert_eq!(
                retained.evidence.source.as_ref().unwrap().content_hash(),
                fixture.source.content_hash()
            );
        }
    }
    assert_eq!(
        headers,
        BTreeSet::from([
            "()".to_owned(),
            "(this: T, cb: (this: T, ...args: any[]) => any)".to_owned(),
            "(cb: (this: T, ...args: any[]) => any, ctx: T)".to_owned(),
            "(cb?: (...args: any[]) => any, ctx?: object)".to_owned(),
        ])
    );
    assert!(BTreeSet::from(["T", "cb", "ctx", "args", "resolve"]).is_subset(&binder_names));
    assert!(output.document().skipped_regions.iter().all(|gap| {
        gap.detail != "stable-scope-identity-unavailable"
            || !owners.iter().any(|entity| {
                contains(
                    entity.evidence.source.as_ref().unwrap().span(),
                    gap.source.span(),
                )
            })
    }));
    no_runtime_certainty(&output);
}

#[test]
fn nested_runtime_formal_keeps_outer_identity_without_weakening_duplicate_guards() {
    let (_, before_native, before) = frame(BEFORE.as_bytes());
    let (_, after_native, after) = frame(AFTER.as_bytes());
    let (_, competing_native, competing) = frame(COMPETING.as_bytes());
    for (parsed, output) in [
        (&before_native, &before),
        (&after_native, &after),
        (&competing_native, &competing),
    ] {
        assert_gap_joins(parsed, output);
    }
    let before_functions = named_functions(&before_native, BEFORE, "stable");
    let after_functions = named_functions(&after_native, AFTER, "stable");
    assert_eq!(before_functions.len(), 1);
    assert_eq!(after_functions.len(), 1);
    let before_owner = owner(before.document(), before_functions[0]);
    let after_owner = owner(after.document(), after_functions[0]);
    assert_eq!(
        before_owner.id, after_owner.id,
        "a body-only runtime arrow cannot change the outer function ID"
    );
    assert_eq!(signature(&before, before_owner.id).0, "(value: number)");
    assert_eq!(signature(&after, after_owner.id).0, "(value: number)");
    let mut parameters = Vec::new();
    for (source, parsed, output, function) in [
        (BEFORE, &before_native, &before, before_owner),
        (AFTER, &after_native, &after, after_owner),
    ] {
        let native = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                    && text(source, fact.span()) == "value"
            })
            .unwrap();
        let parameter = definition(output.document(), native.span());
        assert_eq!(parameter.kind, EntityKind::Parameter);
        assert_eq!(parameter.container, Some(ContainerRef::Entity(function.id)));
        parameters.push(parameter.id);
    }
    assert_eq!(parameters[0], parameters[1]);
    let inner = after_native
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                && text(AFTER, fact.span()) == "inner"
        })
        .unwrap();
    assert_eq!(
        definition(after.document(), inner.span()).kind,
        EntityKind::Parameter
    );
    let chain = ancestors(inner, &after_native);
    assert!(after_native.facts().iter().any(|fact| {
        fact.syntax_kind().as_str() == "typescript.lambda.scope"
            && chain.contains(&fact.local_id())
            && text(AFTER, fact.span()) == "(inner: number) => inner"
    }));
    assert!(after_native.facts().iter().any(|fact| {
        fact.kind() == SyntaxFactKind::Signature && text(AFTER, fact.span()) == "(inner: number)"
    }));
    assert_eq!(
        named_functions(&competing_native, COMPETING, "competing").len(),
        2
    );
    assert!(
        competing
            .document()
            .entities
            .iter()
            .all(|entity| entity.canonical_name != "competing")
    );
    assert!(
        competing
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "stable-scope-identity-unavailable")
    );
    no_runtime_certainty(&before);
    no_runtime_certainty(&after);
    no_runtime_certainty(&competing);
}
