//! Original Q sources qualify finite named-lambda, formal and value-read IR.
//! Runtime contexts and evaluation stay gaps; source generations and header-only
//! identities must remain separate from full callable binding certificates.

use super::*;

const TORQ: &[u8] =
    include_bytes!("../../../../third_party/tree-sitter-q-0.2.12/tests/fixtures/torq/symcount.q");
const KDB: &[u8] = include_bytes!("../fixtures/q-kdb/bucket.q");
const CASE: LanguageCase = LanguageCase {
    name: "q",
    path: "written.q",
    frontend: "tree-sitter-q-0.2.12",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn checked(output: &AnalysisOutput, fixture: &Fixture, bytes: &[u8]) {
    let document = output.document();
    validate_ir_document(document, limits().ir(), &ExtensionSupport::default()).unwrap();
    let source = |reference: &SourceRef| {
        assert_eq!(reference.repository(), fixture.source.repository());
        assert_eq!(reference.generation(), fixture.source.generation());
        assert_eq!(reference.content_hash(), content_hash(bytes));
        assert_eq!(reference.span().file(), fixture.source.span().file());
        assert!(reference.span().end_byte() <= u64::try_from(bytes.len()).unwrap());
    };
    for occurrence in &document.occurrences {
        source(&occurrence.source);
        let start = usize::try_from(occurrence.source.span().start_byte()).unwrap();
        let end = usize::try_from(occurrence.source.span().end_byte()).unwrap();
        assert_eq!(
            occurrence.syntactic_text_hash,
            content_hash(&bytes[start..end])
        );
        assert_eq!(occurrence.repository, fixture.source.repository());
        assert_eq!(occurrence.generation, fixture.source.generation());
    }
    for evidence in document
        .entities
        .iter()
        .map(|entity| &entity.evidence)
        .chain(document.relations.iter().map(|relation| &relation.evidence))
    {
        if let Some(reference) = &evidence.source {
            source(reference);
        }
    }
    assert_ne!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(!document.skipped_regions.is_empty());
    for gap in &document.skipped_regions {
        source(&gap.source);
    }
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
}

fn output(bytes: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(CASE, bytes);
    let result = analyze(
        &analyzer(&provider, CASE),
        &request(&fixture.snapshot, &fixture.source, CASE, &limits()),
        &ExtensionSupport::default(),
    );
    checked(&result, &fixture, bytes);
    result
}

fn definition(
    document: &rootlight_ir::NormalizedIrDocument,
    bytes: &[u8],
    name: &str,
    kind: EntityKind,
    start: usize,
    end: usize,
) -> SymbolId {
    assert_eq!(&bytes[start..end], name.as_bytes());
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == u64::try_from(start).unwrap()
                && site.source.span().end_byte() == u64::try_from(end).unwrap()
        })
        .collect();
    assert_eq!(
        sites.len(),
        1,
        "one exact {kind:?} {name}@{start}..{end}; gaps={:?}",
        document.skipped_regions
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("source-authored definition must resolve to its exact declaration")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.language, "q");
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.canonical_name, name);
    assert_eq!(sites[0].source.content_hash(), content_hash(bytes));
    assert_eq!(sites[0].provenance, entity.provenance);
    symbol
}

fn contains(
    document: &rootlight_ir::NormalizedIrDocument,
    owner: SymbolId,
    member: SymbolId,
    start: usize,
    end: usize,
) {
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == member)
        .unwrap();
    assert_eq!(
        entity.container,
        Some(rootlight_ir::ContainerRef::Entity(owner))
    );
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(owner)
                && relation.object == RelationEndpoint::Entity(member)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    let evidence = edges[0].evidence.source.as_ref().unwrap();
    assert_eq!(evidence.content_hash(), document.files[0].content_hash);
    assert!(evidence.span().start_byte() <= u64::try_from(start).unwrap());
    assert!(evidence.span().end_byte() >= u64::try_from(end).unwrap());
    assert!(!document.relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Contains
            && relation.subject == RelationEndpoint::Entity(member)
            && relation.object == RelationEndpoint::Entity(owner)
    }));
}

fn read(
    document: &rootlight_ir::NormalizedIrDocument,
    owner: SymbolId,
    target: SymbolId,
    start: usize,
    end: usize,
) {
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Read
                && site.source.span().start_byte() == u64::try_from(start).unwrap()
                && site.source.span().end_byte() == u64::try_from(end).unwrap()
        })
        .collect();
    assert_eq!(sites.len(), 1, "one certified Read at {start}..{end}");
    assert_eq!(sites[0].syntax_kind, "q.formal.reference");
    assert_eq!(sites[0].enclosing, Some(owner));
    assert_eq!(
        sites[0].target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    absent(document, OccurrenceRole::Definition, start, end);
}

fn absent(
    document: &rootlight_ir::NormalizedIrDocument,
    role: OccurrenceRole,
    start: usize,
    end: usize,
) {
    assert!(!document.occurrences.iter().any(|site| {
        site.role == role
            && site.source.span().start_byte() == u64::try_from(start).unwrap()
            && site.source.span().end_byte() == u64::try_from(end).unwrap()
    }));
}

fn signature(document: &rootlight_ir::NormalizedIrDocument, symbol: SymbolId) -> String {
    let signatures: Vec<_> = document
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let evidence = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                && evidence.subject() == rootlight_ir::FactRef::Entity(symbol))
            .then(|| evidence.text().to_owned())
        })
        .collect();
    assert_eq!(
        signatures.len(),
        1,
        "signature metadata: extensions={:?}; gaps={:?}",
        document.extensions,
        document.skipped_regions
    );
    signatures[0].clone()
}

#[test]
fn original_torq_crlf_formals_read_and_context_literal_negatives_are_exact() {
    assert_eq!(TORQ.len(), 329);
    assert_eq!(TORQ.windows(2).filter(|pair| *pair == b"\r\n").count(), 7);
    assert!(TORQ.starts_with(b"\\d .dqe\r\n"));
    assert_eq!(&TORQ[141..150], b"`symcount");
    let result = output(TORQ);
    let document = result.document();
    let owner = definition(document, TORQ, "symcount", EntityKind::Function, 112, 120);
    let tab = definition(document, TORQ, "tab", EntityKind::Parameter, 123, 126);
    let col = definition(document, TORQ, "col", EntityKind::Parameter, 127, 130);
    contains(document, owner, tab, 123, 126);
    contains(document, owner, col, 127, 130);
    read(document, owner, col, 207, 210);
    absent(document, OccurrenceRole::Definition, 142, 150);
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Namespace)
    );
    assert!(
        document
            .entities
            .iter()
            .all(|entity| !entity.qualified_name.contains(".dqe"))
    );
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain && gap.detail.starts_with("q-"))
        );
    }
}

#[test]
fn original_kdb_cache_function_owns_exact_formals_despite_other_local_and_global_homonyms() {
    assert_eq!(KDB.len(), 482);
    assert_eq!(
        &KDB[407..449],
        b"f:{[d;s]$[type r:c x:(d;s);r;c[x]:g[d;s]]}"
    );
    let result = output(KDB);
    let document = result.document();
    let owner = definition(document, KDB, "f", EntityKind::Function, 407, 408);
    let date = definition(document, KDB, "d", EntityKind::Parameter, 411, 412);
    let symbol = definition(document, KDB, "s", EntityKind::Parameter, 413, 414);
    contains(document, owner, date, 411, 412);
    contains(document, owner, symbol, 413, 414);
    read(document, owner, date, 429, 430);
    assert_eq!(KDB.windows(2).filter(|text| *text == b"f:").count(), 2);
    assert_eq!(
        KDB.windows(b"f:__absent_kdb_source_control__".len())
            .filter(|text| *text == b"f:__absent_kdb_source_control__")
            .count(),
        0
    );
}

#[test]
fn provider_keeps_one_exact_function_header_with_its_declaration_parent() {
    let bytes = b"owned:{[value](string value)}\n";
    let fixture = Fixture::new(CASE, bytes);
    let budget = limits();
    let request = request(&fixture.snapshot, &fixture.source, CASE, &budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        &provider(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let facts = parsed.facts();
    let headers: Vec<_> = facts
        .iter()
        .filter(|fact| {
            fact.syntax_kind().as_str() == "q.header.signature" && fact.span().start_byte() == 0
        })
        .collect();
    let shape: Vec<_> = facts
        .iter()
        .map(|fact| {
            (
                fact.local_id(),
                fact.parent(),
                fact.depth(),
                fact.kind(),
                fact.syntax_kind().as_str(),
                fact.span(),
            )
        })
        .collect();
    assert_eq!(headers.len(), 1, "actual provider facts: {shape:?}");
    let header = headers[0];
    assert_eq!(header.span().end_byte(), 14, "{shape:?}");
    let owner = facts
        .iter()
        .find(|fact| Some(fact.local_id()) == header.parent())
        .unwrap();
    assert_eq!(
        owner.syntax_kind().as_str(),
        "q.function.declaration",
        "{shape:?}"
    );
    assert_eq!(&bytes[..14], b"owned:{[value]");
}

#[test]
fn body_only_binding_context_changes_preserve_header_ids_and_refuse_stale_reads() {
    let before = b"owned:{[value](string value)}\n";
    let after = b"owned:{[value](string value); value:1}\n";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, CASE);
    let budget = limits();
    let initial = Fixture::new(CASE, before);
    let first = analyze(
        &analyzer,
        &request(&initial.snapshot, &initial.source, CASE, &budget),
        &ExtensionSupport::default(),
    );
    checked(&first, &initial, before);
    let changed = initial.rewrite(after);
    let second = analyze(
        &analyzer,
        &request(&changed.snapshot, &changed.source, CASE, &budget),
        &ExtensionSupport::default(),
    );
    checked(&second, &changed, after);
    assert_ne!(initial.source.generation(), changed.source.generation());
    assert_ne!(initial.source.content_hash(), changed.source.content_hash());
    let owner = definition(
        first.document(),
        before,
        "owned",
        EntityKind::Function,
        0,
        5,
    );
    let parameter = definition(
        first.document(),
        before,
        "value",
        EntityKind::Parameter,
        8,
        13,
    );
    assert_eq!(
        definition(
            second.document(),
            after,
            "owned",
            EntityKind::Function,
            0,
            5
        ),
        owner
    );
    assert_eq!(
        definition(
            second.document(),
            after,
            "value",
            EntityKind::Parameter,
            8,
            13
        ),
        parameter
    );
    assert_eq!(signature(first.document(), owner), "owned:{[value]");
    assert_eq!(
        signature(second.document(), owner),
        signature(first.document(), owner)
    );
    read(first.document(), owner, parameter, 22, 27);
    assert!(
        !second
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Read)
    );
}

#[test]
fn renamed_different_formals_and_disjoint_implicit_lambdas_keep_only_same_owner_reads() {
    for (name, first, second) in [("project", "left", "right"), ("measure", "table", "field")] {
        let text = format!(
            "\\d .renamed\n{name}:{{[{first};{second}] (string {first}); {{{second}}}; {{x!x}}enlist {second}}}\n"
        );
        let bytes = text.as_bytes();
        let result = output(bytes);
        let document = result.document();
        let owner_at = text.find(&format!("{name}:")).unwrap();
        let first_at = text.find(&format!("[{first};")).unwrap() + 1;
        let second_at = text.find(&format!(";{second}]")).unwrap() + 1;
        let owner = definition(
            document,
            bytes,
            name,
            EntityKind::Function,
            owner_at,
            owner_at + name.len(),
        );
        let left = definition(
            document,
            bytes,
            first,
            EntityKind::Parameter,
            first_at,
            first_at + first.len(),
        );
        let right = definition(
            document,
            bytes,
            second,
            EntityKind::Parameter,
            second_at,
            second_at + second.len(),
        );
        contains(document, owner, left, first_at, first_at + first.len());
        contains(document, owner, right, second_at, second_at + second.len());
        let value_at = text.find(&format!("string {first}")).unwrap() + 7;
        read(document, owner, left, value_at, value_at + first.len());
        let value_at = text.rfind(second).unwrap();
        read(document, owner, right, value_at, value_at + second.len());
        let nested_at = text.find(&format!("{{{second}}}")).unwrap() + 1;
        absent(
            document,
            OccurrenceRole::Read,
            nested_at,
            nested_at + second.len(),
        );
        absent(
            document,
            OccurrenceRole::Definition,
            nested_at,
            nested_at + second.len(),
        );
        assert!(
            document
                .entities
                .iter()
                .all(|entity| !entity.qualified_name.contains(".renamed"))
        );
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Function)
                .count(),
            1
        );
    }
}

#[test]
fn duplicate_projected_and_unproved_headers_withhold_parameter_read_authority() {
    for bytes in [
        b"pick:{[arg;arg] arg}\n".as_slice(),
        b"pick:{[;arg] arg}\n".as_slice(),
        b"pick:{[scope.arg] arg}\n".as_slice(),
    ] {
        let result = output(bytes);
        assert!(
            !result
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Parameter)
        );
        assert!(
            !result
                .document()
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Read)
        );
    }
    let bytes = b"pick:{[arg] value \"arg:1\"; string arg}\n";
    let result = output(bytes);
    definition(
        result.document(),
        bytes,
        "arg",
        EntityKind::Parameter,
        7,
        10,
    );
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Read)
    );
}

#[test]
fn recovered_file_cannot_forge_definitions_reads_or_calls_from_earlier_text() {
    let bytes = b"/ ghost:{[hidden]hidden}\nkept:{[arg] \"forged:{[secret]secret}\"; arg}\nbroken:{[value] (string value)\n";
    let result = output(bytes);
    assert!(
        !result
            .document()
            .occurrences
            .iter()
            .any(|site| matches!(site.role, OccurrenceRole::Definition | OccurrenceRole::Read))
    );
    assert!(
        !result
            .document()
            .entities
            .iter()
            .any(|entity| matches!(entity.kind, EntityKind::Function | EntityKind::Parameter))
    );
}

const MARKDOWN_Q: LanguageCase = LanguageCase {
    name: "markdown",
    path: "docs/q-examples.md",
    frontend: "tree-sitter-md-0.5.3",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn markdown_output(source: &str) -> (AnalysisOutput, Fixture) {
    let provider = Arc::new(provider());
    let fixture = Fixture::new(MARKDOWN_Q, source.as_bytes());
    let budget = limits();
    let result = analyze(
        &analyzer(&provider, MARKDOWN_Q),
        &request(&fixture.snapshot, &fixture.source, MARKDOWN_Q, &budget),
        &ExtensionSupport::default(),
    );
    let document = result.document();
    validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(document.files.len(), 1);
    assert_eq!(document.files[0].language, "markdown");
    assert_eq!(
        document.files[0].content_hash,
        content_hash(source.as_bytes())
    );
    assert_ne!(
        result.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| { entity.language == "q" && entity.kind == EntityKind::Namespace })
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|relation| { relation.predicate == RelationPredicate::Calls })
    );
    for site in document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind.starts_with("q."))
    {
        markdown_host_source(&site.source, &fixture, source.as_bytes());
        let start = usize::try_from(site.source.span().start_byte()).unwrap();
        let end = usize::try_from(site.source.span().end_byte()).unwrap();
        assert_eq!(
            site.syntactic_text_hash,
            content_hash(&source.as_bytes()[start..end])
        );
        if site.role == OccurrenceRole::Read {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
    for entity in document
        .entities
        .iter()
        .filter(|entity| entity.language == "q")
    {
        markdown_host_source(
            entity.evidence.source.as_ref().unwrap(),
            &fixture,
            source.as_bytes(),
        );
    }
    (result, fixture)
}

fn markdown_host_source(reference: &SourceRef, fixture: &Fixture, bytes: &[u8]) {
    assert_eq!(reference.repository(), fixture.source.repository());
    assert_eq!(reference.generation(), fixture.source.generation());
    assert_eq!(reference.span().file(), fixture.source.span().file());
    assert_eq!(reference.content_hash(), content_hash(bytes));
    assert!(reference.span().end_byte() <= u64::try_from(bytes.len()).unwrap());
}

#[test]
fn markdown_q_adjacent_crlf_fences_keep_host_spans_headers_and_distinct_written_owners() {
    const BODY: &str = "owned:{[value](string value)}\r\n";
    let mut source = String::from("# Q examples λ😀\r\n\r\n");
    let mut bodies = Vec::new();
    for _ in 0..2 {
        source.push_str("~~~q\r\n");
        let start = source.len();
        source.push_str(BODY);
        bodies.push(start..source.len());
        source.push_str("~~~\r\n");
    }
    let bytes = source.as_bytes();
    let (result, fixture) = markdown_output(&source);
    let document = result.document();
    let mut owners = Vec::new();
    let mut parameters = Vec::new();
    for body in &bodies {
        let owner = definition(
            document,
            bytes,
            "owned",
            EntityKind::Function,
            body.start,
            body.start + 5,
        );
        let parameter = definition(
            document,
            bytes,
            "value",
            EntityKind::Parameter,
            body.start + 8,
            body.start + 13,
        );
        contains(document, owner, parameter, body.start + 8, body.start + 13);
        owners.push(owner);
        parameters.push(parameter);
        assert_eq!(signature(document, owner), "owned:{[value]");
        let headers: Vec<_> = document
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            .filter(|envelope| {
                let header = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                header.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                    && header.subject() == rootlight_ir::FactRef::Entity(owner)
            })
            .collect();
        assert_eq!(headers.len(), 1);
        let header_source = headers[0].evidence.source.as_ref().unwrap();
        markdown_host_source(header_source, &fixture, bytes);
        assert_eq!(
            header_source.span().start_byte(),
            u64::try_from(body.start).unwrap()
        );
        assert_eq!(
            header_source.span().end_byte(),
            u64::try_from(body.start + 14).unwrap()
        );
        let use_span = SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(body.start + 22).unwrap(),
            u64::try_from(body.start + 27).unwrap(),
        )
        .unwrap();
        let uses: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.syntax_kind == "q.formal.reference" && site.source.span() == use_span
            })
            .collect();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].role, OccurrenceRole::Read);
        assert_eq!(uses[0].enclosing, Some(owner));
        assert!(matches!(
            uses[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.domain == FactDomain::Relations
                && gap.detail == "q-native-value-use-or-same-owner-formal-binding-unavailable"
                && gap.source.span() == use_span
                && gap.source.content_hash() == content_hash(bytes)
        }));
        assert!(!document.relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::RefersTo
                && relation.subject == RelationEndpoint::Occurrence(uses[0].id)
        }));
    }
    assert_ne!(owners[0], owners[1]);
    assert_ne!(parameters[0], parameters[1]);
    for (owner, other_parameter) in [(owners[0], parameters[1]), (owners[1], parameters[0])] {
        assert!(!document.relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(owner)
                && relation.object == RelationEndpoint::Entity(other_parameter)
        }));
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.language == "q" && entity.kind == EntityKind::Function)
            .count(),
        2
    );
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.language == "q" && entity.kind == EntityKind::Parameter)
            .count(),
        2
    );
}

#[test]
fn markdown_q_recovered_fence_keeps_its_gap_and_cannot_borrow_a_healthy_neighbor() {
    let mut source = String::from("# Q examples λ😀\r\n\r\n");
    let broken_start = source.len();
    source.push_str("~~~q\r\nowned:{[value](string value)\r\n~~~\r\n");
    let broken_end = source.len();
    source.push_str("~~~q\r\n");
    let healthy_start = source.len();
    source.push_str("owned:{[value](string value)}\r\n~~~\r\n");
    let (result, fixture) = markdown_output(&source);
    let document = result.document();
    let owner = definition(
        document,
        source.as_bytes(),
        "owned",
        EntityKind::Function,
        healthy_start,
        healthy_start + 5,
    );
    let parameter = definition(
        document,
        source.as_bytes(),
        "value",
        EntityKind::Parameter,
        healthy_start + 8,
        healthy_start + 13,
    );
    contains(
        document,
        owner,
        parameter,
        healthy_start + 8,
        healthy_start + 13,
    );
    assert!(!document.occurrences.iter().any(|site| {
        site.syntax_kind.starts_with("q.")
            && matches!(site.role, OccurrenceRole::Definition | OccurrenceRole::Read)
            && site.source.span().start_byte() < u64::try_from(healthy_start).unwrap()
    }));
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.language == "q" && entity.kind == EntityKind::Function)
            .count(),
        1
    );
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.language == "q" && entity.kind == EntityKind::Parameter)
            .count(),
        1
    );
    let gaps: Vec<_> = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == "markdown-code-parse-unavailable"
                && gap.source.span().start_byte() == u64::try_from(broken_start).unwrap()
                && gap.source.span().end_byte() == u64::try_from(broken_end).unwrap()
        })
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].domain, FactDomain::Entities);
    assert_eq!(gaps[0].reason, SkippedRegionReason::ParseError);
    markdown_host_source(&gaps[0].source, &fixture, source.as_bytes());
}
