//! Licensed original Hack declarations preserve physical source and native owners.
//! Lexical structure does not grant import, formal, type, value or call bindings.

use super::*;

const ORIGINAL: &[u8] =
    include_bytes!("../../../../third_party/tree-sitter-hack-0.0.4/tests/fixtures/hack/Node.hack");
const ORIGINAL_LICENSE_COMMENT: &[u8] = concat!(
    "/*\r\n",
    " *  Copyright (c) 2004-present, Facebook, Inc.\r\n",
    " *  All rights reserved.\r\n",
    " *\r\n",
    " *  This source code is licensed under the MIT license found in the\r\n",
    " *  LICENSE file in the root directory of this source tree.\r\n",
    " *\r\n",
    " */",
)
.as_bytes();
const CASE: LanguageCase = LanguageCase {
    name: "hack",
    path: "src/Node.hack",
    frontend: "tree-sitter-hack-0.0.4",
    source: "",
    generated: false,
    body_before: "",
    body_after: "",
};

fn output(source: &[u8]) -> AnalysisOutput {
    let native = Arc::new(provider());
    let fixture = Fixture::new(CASE, source);
    analyze(
        &analyzer(&native, CASE),
        &request(&fixture.snapshot, &fixture.source, CASE, &limits()),
        &ExtensionSupport::default(),
    )
}

fn definition(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &[u8],
    name: &str,
    kind: EntityKind,
    start: usize,
    end: usize,
) -> SymbolId {
    assert_eq!(&source[start..end], name.as_bytes());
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
        "{name}[{start},{end}) must retain its exact physical definition; entities={:?}; gaps={:?}",
        document.entities,
        document.skipped_regions
    );
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("written definition resolves to its own exact declaration")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.language, "hack");
    assert_eq!(entity.canonical_name, name);
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(site.syntactic_text_hash, content_hash(&source[start..end]));
    assert_eq!(site.provenance, entity.provenance);
    symbol
}

fn contains(document: &rootlight_ir::NormalizedIrDocument, owner: SymbolId, member: SymbolId) {
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == member)
        .unwrap();
    assert_eq!(
        entity.container,
        Some(rootlight_ir::ContainerRef::Entity(owner))
    );
    let relations: Vec<_> = document
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Contains
                && relation.subject == RelationEndpoint::Entity(owner)
                && relation.object == RelationEndpoint::Entity(member)
        })
        .collect();
    assert_eq!(relations.len(), 1);
    assert_eq!(
        relations[0]
            .evidence
            .source
            .as_ref()
            .unwrap()
            .content_hash(),
        document.files[0].content_hash
    );
}

#[test]
fn original_xhp_class_and_method_keep_exact_crlf_definitions_and_written_containment() {
    let output = output(ORIGINAL);
    let document = output.document();
    let namespace_text = b"Facebook\\XHP\\Core";
    let namespace_start = ORIGINAL
        .windows(namespace_text.len())
        .position(|window| window == namespace_text)
        .unwrap();
    let namespace = definition(
        document,
        ORIGINAL,
        "Facebook\\XHP\\Core",
        EntityKind::Namespace,
        namespace_start,
        namespace_start + namespace_text.len(),
    );
    let class = definition(document, ORIGINAL, "node", EntityKind::Class, 595, 599);
    let method = definition(
        document,
        ORIGINAL,
        "appendChild",
        EntityKind::Method,
        3250,
        3261,
    );
    contains(document, namespace, class);
    contains(document, class, method);
    assert!(
        document
            .entities
            .iter()
            .all(|entity| entity.kind != EntityKind::Parameter)
    );
    assert_eq!(&ORIGINAL[..219], ORIGINAL_LICENSE_COMMENT);
    let documentation: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.role != OccurrenceRole::Definition)
        .collect();
    let mut original_license_comments = 0;
    for site in documentation {
        assert_eq!(site.role, OccurrenceRole::Documentation);
        assert_eq!(site.source.repository(), document.repository);
        assert_eq!(site.source.generation(), document.generation);
        assert_eq!(site.source.span().file(), document.files[0].id);
        assert_eq!(site.source.content_hash(), content_hash(ORIGINAL));
        assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
        let start = usize::try_from(site.source.span().start_byte()).unwrap();
        let end = usize::try_from(site.source.span().end_byte()).unwrap();
        let text = ORIGINAL.get(start..end).unwrap();
        let line_body = text.strip_suffix(b"\r").unwrap_or(text);
        let complete_line_end =
            ORIGINAL.get(end) == Some(&b'\n') || (end == ORIGINAL.len() && !text.ends_with(b"\r"));
        assert!(
            (text.starts_with(b"/*")
                && text.windows(2).position(|pair| pair == b"*/") == Some(text.len() - 2))
                || (text.starts_with(b"//")
                    && !line_body.contains(&b'\r')
                    && !line_body.contains(&b'\n')
                    && complete_line_end)
                || (text.starts_with(b"<!--")
                    && text.windows(3).position(|triple| triple == b"-->") == Some(text.len() - 3)),
            "documentation must retain one complete physical comment [{start},{end})"
        );
        assert_eq!(site.syntactic_text_hash, content_hash(text));
        assert_eq!(
            site.target,
            OccurrenceTarget::Unresolved {
                text_hash: content_hash(text),
            }
        );
        if (start, end) == (0, 219) {
            assert_eq!(text, ORIGINAL_LICENSE_COMMENT);
            assert_eq!(
                site.syntactic_text_hash,
                content_hash(ORIGINAL_LICENSE_COMMENT)
            );
            original_license_comments += 1;
        }
    }
    assert_eq!(original_license_comments, 1);
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
    assert!(document.skipped_regions.iter().any(|gap| gap.detail == "hack-field-formal-type-or-xhp-attribute-identity-unavailable"));
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "hack-executable-binding-and-call-analysis-unavailable")
    );
}

#[test]
fn fresh_namespace_interface_constructor_and_foreach_body_keep_distinct_owners() {
    let source = b"namespace First; interface Contract { public function read(): void; } class Owner { public function __construct() {} public function run(): void { foreach (vec[1] as $item) { $this->run(); } } } namespace Second; function utility(): void {}";
    let output = output(source);
    let document = output.document();
    let at = |needle: &[u8]| {
        source
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
    };
    let first = definition(
        document,
        source,
        "First",
        EntityKind::Namespace,
        at(b"First"),
        at(b"First") + 5,
    );
    let second = definition(
        document,
        source,
        "Second",
        EntityKind::Namespace,
        at(b"Second"),
        at(b"Second") + 6,
    );
    let interface = definition(
        document,
        source,
        "Contract",
        EntityKind::Interface,
        at(b"Contract"),
        at(b"Contract") + 8,
    );
    let class = definition(
        document,
        source,
        "Owner",
        EntityKind::Class,
        at(b"Owner"),
        at(b"Owner") + 5,
    );
    let constructor = definition(
        document,
        source,
        "__construct",
        EntityKind::Constructor,
        at(b"__construct"),
        at(b"__construct") + 11,
    );
    let method = definition(
        document,
        source,
        "run",
        EntityKind::Method,
        at(b"run"),
        at(b"run") + 3,
    );
    let utility = definition(
        document,
        source,
        "utility",
        EntityKind::Function,
        at(b"utility"),
        at(b"utility") + 7,
    );
    contains(document, first, interface);
    contains(document, first, class);
    contains(document, class, constructor);
    contains(document, class, method);
    contains(document, second, utility);
    assert!(
        document
            .entities
            .iter()
            .all(|entity| !matches!(entity.canonical_name.as_str(), "item" | "$item"))
    );
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
}

#[test]
fn malformed_or_unowned_declarations_remain_gaps_and_comments_never_define_symbols() {
    for source in [
        "class Written { public function missing(): void; }",
        "function outer(): void { class Nested {} }",
        "foreach (vec[1] as $item) { function nested(): void {} }",
        "class Broken { public function missing( }",
    ] {
        let output = output(source.as_bytes());
        let document = output.document();
        assert!(document.entities.iter().all(|entity| !matches!(
            entity.canonical_name.as_str(),
            "missing" | "Nested" | "nested"
        )));
        assert!(!document.skipped_regions.is_empty(), "{source}");
    }
    let source = b"// class FalseOwner { public function ghost(): void {} }\nfunction written(): string { return 'class Hidden {}'; }\n";
    let output = output(source);
    assert!(output.document().entities.iter().all(|entity| !matches!(
        entity.canonical_name.as_str(),
        "FalseOwner" | "ghost" | "Hidden"
    )));
}
