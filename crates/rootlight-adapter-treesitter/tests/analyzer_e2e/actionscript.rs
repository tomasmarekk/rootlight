//! Complete licensed ActionScript source keeps exact native written identities.
//! Native lexical owners prove containment without granting executable bindings.

use super::*;

const ORIGINAL: &[u8] = include_bytes!(
    "../../../../third_party/tree-sitter-actionscript-0.1.0/tests/fixtures/actionscript/IHook.as"
);
const CASE: LanguageCase = LanguageCase {
    name: "actionscript",
    path: "src/IHook.as",
    frontend: "tree-sitter-actionscript-0.1.0",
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
        "{name}[{start},{end}) has exactly one physical written definition; observed={:?}; gaps={:?}",
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .map(|site| (
                site.source.span().start_byte(),
                site.source.span().end_byte(),
                &site.target
            ))
            .collect::<Vec<_>>(),
        document
            .skipped_regions
            .iter()
            .filter(|gap| gap.domain == FactDomain::Entities)
            .map(|gap| (
                gap.source.span().start_byte(),
                gap.source.span().end_byte(),
                gap.detail.as_str()
            ))
            .collect::<Vec<_>>()
    );
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("written definition resolves to its exact declaration")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.language, "actionscript");
    assert_eq!(entity.canonical_name, name);
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(site.syntactic_text_hash, content_hash(&source[start..end]));
    assert_eq!(site.source.generation(), document.generation);
    assert_eq!(site.source.repository(), document.repository);
    assert_eq!(site.source.span().file(), document.files[0].id);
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
    let evidence = relations[0].evidence.source.as_ref().unwrap();
    assert_eq!(evidence.content_hash(), document.files[0].content_hash);
    assert_eq!(evidence.generation(), document.generation);
    assert_eq!(evidence.repository(), document.repository);
    assert_eq!(evidence.span().file(), document.files[0].id);
}

#[test]
fn actionscript_original_interface_and_method_keep_exact_crlf_native_owners() {
    assert_eq!(ORIGINAL.len(), 703);
    assert_eq!(
        ORIGINAL.windows(2).filter(|part| *part == b"\r\n").count(),
        21
    );
    let output = output(ORIGINAL);
    let document = output.document();
    validate_ir_document(document, limits().ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(document.files.len(), 1);
    assert_eq!(document.files[0].byte_length, 703);
    assert_eq!(document.files[0].content_hash, content_hash(ORIGINAL));
    assert_eq!(
        document.provenance[0].frontend_version.as_deref(),
        Some("tree-sitter-actionscript-0.1.0")
    );
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    assert_eq!(module.canonical_name, CASE.path);
    assert_eq!(
        module.evidence.source.as_ref().unwrap().span(),
        document.files[0].evidence.source.as_ref().unwrap().span()
    );
    let namespace = definition(
        document,
        ORIGINAL,
        "robotlegs.bender.framework.api",
        EntityKind::Namespace,
        412,
        442,
    );
    let interface = definition(document, ORIGINAL, "IHook", EntityKind::Interface, 660, 665);
    let method = definition(document, ORIGINAL, "hook", EntityKind::Method, 682, 686);
    contains(document, module.id, namespace);
    contains(document, namespace, interface);
    contains(document, interface, method);
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
    assert!(!document.occurrences.iter().any(|site| matches!(
        site.role,
        OccurrenceRole::CallSite | OccurrenceRole::Read | OccurrenceRole::Write
    )));
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail
                == "actionscript-type-contract-and-inheritance-bindings-unavailable")
    );
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "syntax-error-recovery")
    );
}

#[test]
fn actionscript_class_functions_and_interface_accessors_follow_their_native_owners() {
    let source = b"package api { public class Owner { public function run():void { function nested():void {} } public function get value():String { return \"written\"; } public function set value(next:String):void { trace(next); } } public function free():void {} public interface IValue { function get value():String; function set value(next:String):void; } }";
    let output = output(source);
    let document = output.document();
    validate_ir_document(document, limits().ir(), &ExtensionSupport::default()).unwrap();
    let locate = |name: &[u8], nth: usize| {
        source
            .windows(name.len())
            .enumerate()
            .filter(|(_, part)| *part == name)
            .nth(nth)
            .unwrap()
            .0
    };
    let owner = definition(
        document,
        source,
        "Owner",
        EntityKind::Class,
        locate(b"Owner", 0),
        locate(b"Owner", 0) + 5,
    );
    let run = definition(
        document,
        source,
        "run",
        EntityKind::Method,
        locate(b"run", 0),
        locate(b"run", 0) + 3,
    );
    let nested = definition(
        document,
        source,
        "nested",
        EntityKind::Function,
        locate(b"nested", 0),
        locate(b"nested", 0) + 6,
    );
    let interface = definition(
        document,
        source,
        "IValue",
        EntityKind::Interface,
        locate(b"IValue", 0),
        locate(b"IValue", 0) + 6,
    );
    contains(document, owner, run);
    contains(document, run, nested);
    for (index, container) in [(0, owner), (1, owner), (2, interface), (3, interface)] {
        let start = locate(b"value", index);
        let method = definition(
            document,
            source,
            "value",
            EntityKind::Method,
            start,
            start + 5,
        );
        contains(document, container, method);
    }
    let free = locate(b"free", 0);
    definition(
        document,
        source,
        "free",
        EntityKind::Function,
        free,
        free + 4,
    );
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
    assert!(
        document.skipped_regions.iter().any(
            |gap| gap.detail == "actionscript-executable-binding-and-call-analysis-unavailable"
        )
    );
}

#[test]
fn actionscript_default_package_and_dollar_names_keep_written_identity() {
    let source = b"package { public class $Owner { public function get():void {} public function set():void {} } }";
    let output = output(source);
    let document = output.document();
    let owner_start = source
        .windows(6)
        .position(|part| part == b"$Owner")
        .unwrap();
    let owner = definition(
        document,
        source,
        "$Owner",
        EntityKind::Class,
        owner_start,
        owner_start + 6,
    );
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    contains(document, module.id, owner);
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Namespace)
    );
    for name in ["get", "set"] {
        let start = source
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        let method = definition(
            document,
            source,
            name,
            EntityKind::Method,
            start,
            start + name.len(),
        );
        contains(document, owner, method);
    }
}

#[test]
fn actionscript_comments_strings_calls_recovery_and_permissive_shapes_do_not_forge_definitions() {
    let source = b"package api { public class Owner { public function run():void { var text:String = \"interface Fake { function ghost():void; }\"; /* class Hidden {} */ ghost(); } public class Nested {} } }";
    let analyzed = output(source);
    let document = analyzed.document();
    assert!(!document.entities.iter().any(|entity| matches!(
        entity.canonical_name.as_str(),
        "Fake" | "ghost" | "Hidden" | "Nested" | "text"
    )));
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "actionscript-native-declaration-identity-unavailable")
    );
    assert!(
        document
            .relations
            .iter()
            .all(|relation| relation.predicate == RelationPredicate::Contains)
    );
    for source in [
        "class Written;",
        "class Written.other {}",
        "package api { public interface Broken { function missing():; } }",
    ] {
        let output = output(source.as_bytes());
        assert!(
            output
                .document()
                .entities
                .iter()
                .all(|entity| entity.kind == EntityKind::Module),
            "{source}"
        );
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .all(|site| site.role != OccurrenceRole::Definition)
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities)
        );
    }
}

#[test]
fn actionscript_constructors_require_direct_class_name_and_constructor_header_contract() {
    for visibility in ["public ", ""] {
        let source = format!("public class Owner {{ {visibility}function Owner() {{}} }}");
        let analyzed = output(source.as_bytes());
        let document = analyzed.document();
        let class_start = source.find("Owner").unwrap();
        let constructor_start = source.rfind("Owner").unwrap();
        let class = definition(
            document,
            source.as_bytes(),
            "Owner",
            EntityKind::Class,
            class_start,
            class_start + 5,
        );
        let constructor = definition(
            document,
            source.as_bytes(),
            "Owner",
            EntityKind::Constructor,
            constructor_start,
            constructor_start + 5,
        );
        contains(document, class, constructor);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Constructor)
                .count(),
            1
        );
    }
    for accessor in [
        "get Owner():String { return \"written\"; }",
        "set Owner(value:String):void {}",
    ] {
        let source = format!("public class Owner {{ public function {accessor} }}");
        let analyzed = output(source.as_bytes());
        let start = source.rfind("Owner").unwrap();
        definition(
            analyzed.document(),
            source.as_bytes(),
            "Owner",
            EntityKind::Method,
            start,
            start + 5,
        );
        assert!(
            !analyzed
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Constructor)
        );
    }
    for header in [
        "private function Owner()",
        "protected function Owner()",
        "internal function Owner()",
        "custom function Owner()",
        "static function Owner()",
        "override function Owner()",
        "public static function Owner()",
        "public function Owner():void",
        "public function Owner():String",
    ] {
        let source = format!("public class Owner {{ {header} {{}} }}");
        let analyzed = output(source.as_bytes());
        let document = analyzed.document();
        let class_start = source.find("Owner").unwrap();
        definition(
            document,
            source.as_bytes(),
            "Owner",
            EntityKind::Class,
            class_start,
            class_start + 5,
        );
        let start = u64::try_from(source.rfind("Owner").unwrap()).unwrap();
        assert!(
            !document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            }),
            "{header}"
        );
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.detail == "actionscript-native-declaration-identity-unavailable")
        );
    }
    let source = b"function Owner() {}";
    let analyzed = output(source);
    definition(
        analyzed.document(),
        source,
        "Owner",
        EntityKind::Function,
        9,
        14,
    );
    assert!(
        !analyzed
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Constructor)
    );
    let source = b"public class Owner { public function owner() {} }";
    let analyzed = output(source);
    let start = source.windows(5).position(|part| part == b"owner").unwrap();
    definition(
        analyzed.document(),
        source,
        "owner",
        EntityKind::Method,
        start,
        start + 5,
    );
    assert!(
        !analyzed
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Constructor)
    );
    let analyzed = output(b"public class Owner {}");
    assert!(
        !analyzed
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Constructor)
    );
}

#[test]
fn actionscript_original_rename_and_restoration_rebind_current_source_and_generation() {
    let native = Arc::new(provider());
    let analyzer = analyzer(&native, CASE);
    let original = Fixture::new(CASE, ORIGINAL);
    let first = analyze(
        &analyzer,
        &request(&original.snapshot, &original.source, CASE, &limits()),
        &ExtensionSupport::default(),
    );
    definition(
        first.document(),
        ORIGINAL,
        "hook",
        EntityKind::Method,
        682,
        686,
    );
    let mut changed = ORIGINAL.to_vec();
    changed.splice(682..686, b"invoke".iter().copied());
    let changed_fixture = original.rewrite(&changed);
    let updated = analyze(
        &analyzer,
        &request(
            &changed_fixture.snapshot,
            &changed_fixture.source,
            CASE,
            &limits(),
        ),
        &ExtensionSupport::default(),
    );
    definition(
        updated.document(),
        &changed,
        "invoke",
        EntityKind::Method,
        682,
        688,
    );
    assert!(
        !updated
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "hook")
    );
    assert_ne!(first.document().generation, updated.document().generation);
    let restored_fixture = changed_fixture.rewrite(ORIGINAL).next_generation();
    let restored = analyze(
        &analyzer,
        &request(
            &restored_fixture.snapshot,
            &restored_fixture.source,
            CASE,
            &limits(),
        ),
        &ExtensionSupport::default(),
    );
    definition(
        restored.document(),
        ORIGINAL,
        "hook",
        EntityKind::Method,
        682,
        686,
    );
    assert!(
        !restored
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "invoke")
    );
    assert_eq!(
        restored.document().files[0].content_hash,
        first.document().files[0].content_hash
    );
    assert_ne!(
        restored.document().generation,
        updated.document().generation
    );
}
