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

mod native_parse_diagnostics {
    //! Manual native diagnostics bind original bytes to the preferred AS parser.
    //! This ignored collector reports parser recovery, never product coverage.

    use std::{
        fs::{File, OpenOptions},
        io::{self, BufWriter, Read, Write},
        ops::ControlFlow,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    use rootlight_ids::content_hash;
    use serde_json::{Value, json};
    use tree_sitter::{ParseOptions, Parser, Point, Tree};

    const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
    const MAX_VISITED_NODES: usize = 131_072;
    const MAX_EMITTED_ISSUES: usize = 512;
    const MAX_DEPTH: usize = 256;
    const MAX_PROGRESS_CALLBACKS: usize = 65_536;
    const MAX_CONTEXT_BYTES: usize = 96;
    const FILE_SECONDS: u64 = 5;
    const TOTAL_SECONDS: u64 = 60;

    // SHA-256 pins come from the closed read-only triage, not this process.
    // Actual ContentHash below is computed from exactly the bytes handed to TS.
    const INPUTS: [(&str, usize, &str); 26] = [
        (
            "src/robotlegs/bender/extensions/commandCenter/impl/CommandTriggerMap.as",
            2943,
            "20590960103899102f46a8e0b01803bef9983ef39c52c13d79665c81d81750ff",
        ),
        (
            "src/robotlegs/bender/extensions/localEventMap/impl/EventMap.as",
            5324,
            "f87690ef998f7c75b4121dcc3e08e68a0aa875a19fcb6e34eecb9efd3c22edc5",
        ),
        (
            "src/robotlegs/bender/extensions/matching/PackageFilter.as",
            4527,
            "c65f666ec960658426ccbd697b4533e68eeaa5430b9263260b21eaf618ef50cb",
        ),
        (
            "src/robotlegs/bender/extensions/matching/PackageMatcher.as",
            3904,
            "33a7d532baa5912e211ee1c218ec378b4d6eff1a7bdb56386520d712e68d06eb",
        ),
        (
            "src/robotlegs/bender/extensions/matching/TypeFilter.as",
            4236,
            "ed94a2d129df2b00b140dd0f6b8bd8d0e2dec6eb5581c03adb54c2129d00ae75",
        ),
        (
            "src/robotlegs/bender/extensions/matching/TypeMatcher.as",
            3718,
            "6b8596e2a944c8a61edb9b798dd9e97ab3f08fdeca8996d18defcb32c2007ace",
        ),
        (
            "src/robotlegs/bender/extensions/mediatorMap/api/IMediatorMap.as",
            2572,
            "7e41c3a2aa4ee5d61615da04d14692854150892de6ffec9facabfbca5e73844e",
        ),
        (
            "src/robotlegs/bender/extensions/mediatorMap/impl/MediatorFactory.as",
            5202,
            "98d94ffdd9ca20f002954ccf3ba61913ce0d5dbcbb39bcb40e68dbac8e3cf3ef",
        ),
        (
            "src/robotlegs/bender/extensions/mediatorMap/impl/MediatorMap.as",
            4062,
            "bf143c2b3534b3045041952f471b0832418108048d6bb090f319501476f24b16",
        ),
        (
            "src/robotlegs/bender/extensions/mediatorMap/impl/MediatorViewHandler.as",
            3921,
            "10e99aca7e30be5b5d4598456ab9fc8fbd39b6edc9caa6ba5c3d838dc2750339",
        ),
        (
            "src/robotlegs/bender/extensions/modularity/impl/ModuleConnector.as",
            3767,
            "51560806a617307545d481be0ab4f26170377e8bcf0f08b3f25d88daf190ad33",
        ),
        (
            "src/robotlegs/bender/extensions/viewManager/impl/ContainerRegistry.as",
            6631,
            "da4491e21df18459f85b4540b2262058080f39a0d7a692e8c1682aec46733475",
        ),
        (
            "src/robotlegs/bender/extensions/viewManager/ViewManagerExtension.as",
            2913,
            "8475f86a68fe2fe5f1781b2846ace05872694e17c3f0d3b1345c93cdea26ba90",
        ),
        (
            "src/robotlegs/bender/extensions/viewProcessorMap/impl/ViewProcessorFactory.as",
            6499,
            "c6c3ad04fade244f173f38fe903ea064daf7da1bca50c0a1837ab9db9a4ea8cc",
        ),
        (
            "src/robotlegs/bender/extensions/viewProcessorMap/impl/ViewProcessorMap.as",
            4019,
            "eb262f20c8982a5241273db1d7a2210b22e304c4c1bc69fe9f9d9b6ae19ffb38",
        ),
        (
            "src/robotlegs/bender/extensions/viewProcessorMap/impl/ViewProcessorViewHandler.as",
            3888,
            "193b9c58bc7da5f5b5c1931c34a090a4ba18d000141cf5ef74b09a631d7bb4b5",
        ),
        (
            "src/robotlegs/bender/extensions/vigilance/VigilanceExtension.as",
            3187,
            "8d6b6aef13f556517d6063a45839342b1ac37782c29cfad550c01f14521bde81",
        ),
        (
            "src/robotlegs/bender/mxml/ContextBuilderTag.as",
            3572,
            "35a70e828dc8ca296d0bc86b608b2648c9b8664f68456cd28af9699582b30eb0",
        ),
        (
            "test/org/flexunit/asserts/assertEqualsArraysIgnoringOrder.as",
            2551,
            "3b63c004174f38eebf4decca16ce8a6405acc7ad1d966185164c72f6626af45a",
        ),
        (
            "test/robotlegs/bender/extensions/commandCenter/impl/CommandExecutorTest.as",
            20865,
            "64aded64d2c6808c74f1325fc5caffd9fc8186c7530d2f26e92c6709451861f1",
        ),
        (
            "test/robotlegs/bender/extensions/commandCenter/impl/CommandMapperTest.as",
            2855,
            "f31bdf586a17c30a7b6772c4026c5946804dac98af8a7c7984919583d4831414",
        ),
        (
            "test/robotlegs/bender/extensions/commandCenter/support/ClassReportingCallbackGuard.as",
            1236,
            "1d79e5e339533ee1adccb1497dea861f4e412cc374f40f06816f14a6ef989fe9",
        ),
        (
            "test/robotlegs/bender/extensions/commandCenter/support/ClassReportingCallbackGuard2.as",
            1236,
            "606afccf0818281c9efa462ae86b2df44088a3ef3d2f4cb2341c43c446ac71d2",
        ),
        (
            "test/robotlegs/bender/extensions/directCommandMap/impl/DirectCommandMapperTest.as",
            5838,
            "7bceaebdfed562907a3b03c246c7130dde297e3f35f9fab4e70535a95b6016bf",
        ),
        (
            "test/robotlegs/bender/framework/impl/LifecycleTest.as",
            14231,
            "f052f65e69df4f1ab4c056d4c5576f9ad62b0d9609d59b86aa78bf58d3197a27",
        ),
        (
            "test/robotlegs/bender/framework/impl/MessageDispatcherTest.as",
            16057,
            "1f52bbaa73f06efacec573a1057711201c982a066f9d34daa54a611b8f9a5bda",
        ),
    ];

    fn emit(writer: &mut BufWriter<File>, record: Value) -> io::Result<()> {
        serde_json::to_writer(&mut *writer, &record).map_err(io::Error::other)?;
        writer.write_all(b"\n")
    }

    fn stop_reason(deadline: Instant, cancel: Option<&Path>) -> Option<&'static str> {
        if Instant::now() >= deadline {
            return Some("deadline");
        }
        match cancel.map(Path::try_exists) {
            Some(Ok(true)) => Some("external-cancel-flag"),
            Some(Err(_)) => Some("cancel-flag-probe-failed"),
            _ => None,
        }
    }

    fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("source is not a regular file"));
        }
        let mut source = Vec::new();
        file.take(u64::try_from(MAX_SOURCE_BYTES + 1).unwrap())
            .read_to_end(&mut source)?;
        Ok(source)
    }

    fn context(source: &[u8], start: usize, end: usize) -> Value {
        let context_start = start.saturating_sub(MAX_CONTEXT_BYTES / 2);
        let context_end = end
            .max(start.saturating_add(1))
            .saturating_add(MAX_CONTEXT_BYTES / 2)
            .min(source.len())
            .min(context_start.saturating_add(MAX_CONTEXT_BYTES));
        let escaped: String = source
            .get(context_start..context_end)
            .unwrap_or_default()
            .iter()
            .flat_map(|byte| std::ascii::escape_default(*byte))
            .map(char::from)
            .collect();
        json!({
            "byte_start": context_start,
            "byte_end_exclusive": context_end,
            "escaped_ascii_bytes": escaped,
            "maximum_context_bytes": MAX_CONTEXT_BYTES,
            "node_context_truncated": start < context_start || end > context_end,
            "source_prefix_omitted": context_start > 0,
            "source_suffix_omitted": context_end < source.len(),
            "scope": "bounded physical byte context; no decoding or newline normalization",
        })
    }

    fn walk_errors(
        writer: &mut BufWriter<File>,
        tree: &Tree,
        source: &[u8],
        path: &str,
        deadline: Instant,
        cancel: Option<&Path>,
    ) -> io::Result<Value> {
        let mut cursor = tree.root_node().walk();
        let mut visited = 0_usize;
        let mut issues = 0_usize;
        let mut depth = 0_usize;
        let mut truncated_reason = None;
        'walk: loop {
            if let Some(reason) = stop_reason(deadline, cancel) {
                truncated_reason = Some(reason);
                break;
            }
            if visited >= MAX_VISITED_NODES {
                truncated_reason = Some("visited-node-budget");
                break;
            }
            visited += 1;
            let node = cursor.node();
            if node.is_error() || node.is_missing() {
                emit(
                    writer,
                    json!({
                        "record": "native_issue",
                        "path": path,
                        "kind": node.kind(),
                        "kind_id": node.kind_id(),
                        "is_error": node.is_error(),
                        "is_missing": node.is_missing(),
                        "is_named": node.is_named(),
                        "has_error": node.has_error(),
                        "byte_start": node.start_byte(),
                        "byte_end_exclusive": node.end_byte(),
                        "start_point": [node.start_position().row, node.start_position().column],
                        "end_point": [node.end_position().row, node.end_position().column],
                        "depth": depth,
                        "parent": node.parent().map(|parent| json!({
                            "kind": parent.kind(),
                            "byte_start": parent.start_byte(),
                            "byte_end_exclusive": parent.end_byte(),
                        })),
                        "context": context(source, node.start_byte(), node.end_byte()),
                        "range_scope": "actual preferred native node; zero-based half-open bytes",
                    }),
                )?;
                issues += 1;
                if issues >= MAX_EMITTED_ISSUES {
                    truncated_reason = Some("emitted-issue-budget");
                    break;
                }
            }
            if node.child_count() > 0 {
                if depth >= MAX_DEPTH {
                    truncated_reason = Some("native-depth-budget");
                    break;
                }
                if cursor.goto_first_child() {
                    depth += 1;
                    continue;
                }
            }
            loop {
                if let Some(reason) = stop_reason(deadline, cancel) {
                    truncated_reason = Some(reason);
                    break 'walk;
                }
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    break 'walk;
                }
                depth = depth.saturating_sub(1);
            }
        }
        Ok(json!({
            "visited_nodes": visited,
            "emitted_issues": issues,
            "truncated": truncated_reason.is_some(),
            "truncated_reason": truncated_reason,
            "traversal_complete": truncated_reason.is_none(),
            "walk_scope": "all named and anonymous native children; iterative DFS",
        }))
    }

    fn diagnose_file(
        writer: &mut BufWriter<File>,
        corpus: &Path,
        pin: (&str, usize, &str),
        deadline: Instant,
        cancel: Option<&Path>,
    ) -> io::Result<Value> {
        let (path, expected_bytes, expected_sha256) = pin;
        let physical = corpus.join(path).canonicalize()?;
        if !physical.starts_with(corpus) {
            return Err(io::Error::other(
                "source resolves outside the explicit corpus root",
            ));
        }
        let source = read_bounded(&physical)?;
        let read_complete = source.len() <= MAX_SOURCE_BYTES;
        let actual_content_hash = content_hash(&source).to_string();
        if !read_complete || source.len() != expected_bytes {
            return Ok(json!({
                "record": "file_result", "path": path, "complete": false,
                "status": "input-rejected", "truncated": !read_complete,
                "reason": "source-byte-limit-or-pinned-size-mismatch",
                "observed_bytes": source.len(), "expected_bytes": expected_bytes,
                "expected_sha256": expected_sha256,
                "actual_content_hash": actual_content_hash,
                "content_hash_scope": if read_complete { "complete physical read; not parsed" } else { "bounded prefix; not parsed" },
            }));
        }
        emit(
            writer,
            json!({
                "record": "file_input", "path": path,
                "observed_bytes": source.len(), "expected_bytes": expected_bytes,
                "expected_sha256": expected_sha256,
                "sha256_scope": "external pre/post physical verification required; not computed in this process",
                "actual_content_hash": actual_content_hash,
                "content_hash_scope": "Rootlight ContentHash/BLAKE3 over the exact complete original byte slice parsed below",
                "input_normalization": "none; original CRLF/BOM/UTF-8 bytes preserved",
            }),
        )?;

        let language: tree_sitter::Language = tree_sitter_actionscript::LANGUAGE.into();
        let mut parser = Parser::new();
        parser.set_language(&language).map_err(io::Error::other)?;
        let mut callback_count = 0_usize;
        let mut last_byte_offset = 0_usize;
        let mut parse_stopped = None;
        let tree = {
            let mut input = |offset: usize, _: Point| {
                let end = offset.saturating_add(4096).min(source.len());
                source.get(offset..end).unwrap_or_default()
            };
            let mut progress = |state: &tree_sitter::ParseState| {
                callback_count += 1;
                last_byte_offset = state.current_byte_offset();
                let reason = stop_reason(deadline, cancel).or_else(|| {
                    (callback_count >= MAX_PROGRESS_CALLBACKS).then_some("parse-progress-budget")
                });
                if let Some(reason) = reason {
                    parse_stopped = Some(reason);
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            };
            parser.parse_with_options(
                &mut input,
                None,
                Some(ParseOptions::new().progress_callback(&mut progress)),
            )
        };
        let Some(tree) = tree else {
            return Ok(json!({
                "record": "file_result", "path": path, "complete": false,
                "status": "native-parse-incomplete", "truncated": true,
                "parse_stop_reason": parse_stopped.unwrap_or("parser-returned-no-tree"),
                "progress_callbacks": callback_count, "last_progress_byte_offset": last_byte_offset,
                "root_has_error": null, "actual_content_hash": actual_content_hash,
            }));
        };
        let root = tree.root_node();
        let traversal = walk_errors(writer, &tree, &source, path, deadline, cancel)?;
        Ok(json!({
            "record": "file_result", "path": path, "status": "native-tree-observed",
            "complete": traversal["traversal_complete"],
            "truncated": traversal["truncated"],
            "actual_content_hash": actual_content_hash,
            "root_kind": root.kind(), "root_has_error": root.has_error(),
            "root_is_error": root.is_error(), "root_is_missing": root.is_missing(),
            "root_byte_start": root.start_byte(), "root_byte_end_exclusive": root.end_byte(),
            "progress_callbacks": callback_count, "last_progress_byte_offset": last_byte_offset,
            "parse_stop_reason": parse_stopped,
            "traversal": traversal,
        }))
    }

    #[test]
    #[ignore = "manual native diagnostics require explicit original corpus, output and source-frame verification"]
    fn robotlegs_original_parse_error_nodes() -> io::Result<()> {
        let corpus = PathBuf::from(
            std::env::var_os("ROOTLIGHT_ACTIONSCRIPT_NATIVE_DIAGNOSTICS_CORPUS")
                .ok_or_else(|| io::Error::other("explicit original corpus root is required"))?,
        )
        .canonicalize()?;
        let output = PathBuf::from(
            std::env::var_os("ROOTLIGHT_ACTIONSCRIPT_NATIVE_DIAGNOSTICS_OUTPUT")
                .ok_or_else(|| io::Error::other("explicit new JSONL output path is required"))?,
        );
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .ok_or_else(|| io::Error::other("workspace root unavailable"))?;
        let permitted_output = workspace.join("target").canonicalize()?;
        let output_parent = output
            .parent()
            .ok_or_else(|| io::Error::other("output parent required"))?
            .canonicalize()?;
        if !output_parent.starts_with(permitted_output) {
            return Err(io::Error::other(
                "diagnostic output must remain under workspace target",
            ));
        }
        let cancel =
            std::env::var_os("ROOTLIGHT_ACTIONSCRIPT_NATIVE_DIAGNOSTICS_CANCEL").map(PathBuf::from);
        let mut writer = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(output)?,
        );
        let language: tree_sitter::Language = tree_sitter_actionscript::LANGUAGE.into();
        emit(
            &mut writer,
            json!({
                "record": "suite_start", "schema": "rootlight.actionscript-native-error-diagnostics/1",
                "expected_input_files": INPUTS.len(), "expected_input_bytes": INPUTS.iter().map(|pin| pin.1).sum::<usize>(),
                "actual_language_name": language.name(), "actual_language_abi": language.abi_version(),
                "runtime_version_scope": "declared local Cargo pin 0.26.11; linked artifact identity requires separate compiler receipt",
                "input_execution": false, "diagnostic_scope": "original native parse recovery only; no product coverage assertion",
                "external_cancel_flag_configured": cancel.is_some(),
                "limits": {"source_bytes_per_file": MAX_SOURCE_BYTES, "visited_nodes_per_file": MAX_VISITED_NODES,
                    "emitted_issues_per_file": MAX_EMITTED_ISSUES, "depth": MAX_DEPTH, "context_bytes": MAX_CONTEXT_BYTES,
                    "progress_callbacks_per_file": MAX_PROGRESS_CALLBACKS, "seconds_per_file": FILE_SECONDS, "seconds_total": TOTAL_SECONDS},
            }),
        )?;
        if language.name() != Some("actionscript") || language.abi_version() != 15 {
            emit(
                &mut writer,
                json!({"record": "suite_result", "complete": false, "reason": "unexpected-native-language-table"}),
            )?;
            writer.flush()?;
            return Err(io::Error::other(
                "preferred ActionScript ABI15 factory required",
            ));
        }

        let global_deadline = Instant::now() + Duration::from_secs(TOTAL_SECONDS);
        let mut complete_files = 0_usize;
        let mut files_with_native_error = 0_usize;
        for pin in INPUTS {
            let result = if let Some(reason) = stop_reason(global_deadline, cancel.as_deref()) {
                json!({"record": "file_result", "path": pin.0, "complete": false, "truncated": true,
                    "status": "not-observed", "reason": reason, "expected_bytes": pin.1, "expected_sha256": pin.2})
            } else {
                let deadline =
                    global_deadline.min(Instant::now() + Duration::from_secs(FILE_SECONDS));
                diagnose_file(&mut writer, &corpus, pin, deadline, cancel.as_deref()).unwrap_or_else(|error| {
                    json!({"record": "file_result", "path": pin.0, "complete": false, "truncated": true,
                        "status": "diagnostic-incomplete", "reason": error.to_string().chars().take(512).collect::<String>(),
                        "expected_bytes": pin.1, "expected_sha256": pin.2})
                })
            };
            complete_files += usize::from(result["complete"].as_bool() == Some(true));
            files_with_native_error +=
                usize::from(result["root_has_error"].as_bool() == Some(true));
            emit(&mut writer, result)?;
        }
        emit(
            &mut writer,
            json!({
                "record": "suite_result", "expected_files": INPUTS.len(), "file_results_emitted": INPUTS.len(),
                "complete_files": complete_files, "files_with_native_error": files_with_native_error,
                "complete": complete_files == INPUTS.len(), "truncated": complete_files != INPUTS.len(),
                "sha256_scope": "external pre/post verifier must conserve all 26 original pins and actual runner/dependency hashes",
            }),
        )?;
        writer.flush()?;
        if complete_files != INPUTS.len() {
            return Err(io::Error::other(
                "native diagnostic observations are incomplete; inspect retained JSONL",
            ));
        }
        Ok(())
    }
}
