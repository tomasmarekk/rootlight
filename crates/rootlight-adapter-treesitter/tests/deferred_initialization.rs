//! Public parsing and normalized-IR contracts for deferred built-in queries.
//! These compare observable behavior with the complete eager audit; fresh-registry
//! unit tests separately prove initialization counts and shared-query ownership.

use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::{
    AdapterError, AnalysisLimits, AnalysisOutput, AnalysisRequest, BatchThresholds, EncodingId,
    GenerationBoundSnapshot, LanguageId, MemoryAdmissionPolicy, ParseOutput, ParseProvider,
    ParseRequest, RequestError, StreamLimits, execute_analysis, execute_parse,
};
use rootlight_adapter_treesitter::{
    GrammarRegistry, ParserSettings, ReuseInvalidation, ReuseStatus, RuntimeConfig,
    TreeSitterAnalyzer, TreeSitterProvider,
};
use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::content_hash;
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, CoverageStatus, ExtensionSupport, IrLimits, OccurrenceRole,
    OccurrenceTarget, ProducerIdentity, SourceRef, SourceSpan,
};
use rootlight_vfs::{RelativePath, RepositoryRoot, SourceSnapshot};
use tempfile::{TempDir, tempdir_in};

const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_NODES: usize = 16_384;
const MAX_DEPTH: usize = 128;
const MEMORY_POLICY: MemoryAdmissionPolicy =
    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback;

const CASES: [(&str, &str, &[u8]); 128] = [
    ("written.jsonnet", "jsonnet", include_bytes!("fixtures/jsonnet/primitives.jsonnet")),
    ("written.ll", "llvm", include_bytes!("fixtures/llvm/primitives.ll")),
    ("view.svelte", "svelte", include_bytes!("fixtures/svelte/primitives.svelte")),
        ("shader.slang", "slang", include_bytes!("fixtures/slang/primitives.slang")),
    ("written.bzl", "starlark", include_bytes!("fixtures/starlark/primitives.bzl")),
    ("written.cu", "cuda", b"__global__ void kernel(int value) {}\nvoid launch(int scalar) { int next = scalar * 2; kernel<<<1, 1>>>(next); }\n"),
    ("written.liquid", "liquid", b"{% for item in entries %}{{ item }}{% endfor %}"),
    ("written.idr", "idris", b"global : Type\nglobal = Type\nreader : Type\nreader = global\n"),
    ("written.sed", "sed", b":entry\r\nb entry\r\n"),
    ("written.wl", "wolfram", b"owned[value_String] := Module[{}, external[value]];\n"),
    ("written.pug", "pug", include_bytes!("fixtures/pug/hash.pug")),
    ("written.lean", "lean", b"def owned (value : Nat) := value\n"),
    ("written.coffee", "coffeescript", b"class Written\n  measure: ->\n    value = 1\n    value\n"),
    ("Dockerfile", "dockerfile", b"FROM scratch AS written\n"),
    ("meson.build", "meson", b"items = [1]\nforeach item : items\nendforeach\n"),
    ("written.gd", "gdscript", b"class_name Written\nfunc measure():\n    return 1\n"),
    ("written.chpl", "chapel", include_bytes!("fixtures/chapel/genhashkey32.chpl")),
    ("written.qs","qsharp",include_bytes!("fixtures/qsharp/Shorthand.qs")),
    ("written.sml", "standard-ml", include_bytes!("fixtures/standard_ml/deephandle.sml")),
    ("written.wat", "webassembly", include_bytes!("fixtures/webassembly/sieve.wat")),
    ("written.mojo", "mojo", include_bytes!("fixtures/mojo/llama2.mojo")),
    ("written.ring", "ring", include_bytes!("fixtures/ring/htmlfunctions.ring")),
    ("written.ha", "hare", include_bytes!("fixtures/hare/original-part1.ha")),
    ("written.hx", "haxe", b"class Written { static function measure() { var value = 1; consume(value); } }"),
    (
        "SettingsUiState.qml",
        "qml",
        include_bytes!("fixtures/qml/SettingsUiState.qml"),
    ),
    (
        "measurement.mo",
        "modelica",
        b"within Neutral;\nfunction measure\n input Real value;\n output Real result;\nalgorithm\n result := value;\nend measure;\n",
    ),
    (
        "measurement.schema.json",
        "json-schema",
        br##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":{"Measurement":{"type":"object","properties":{"value":{"type":"number"}}}},"properties":{"result":{"$ref":"#/$defs/Measurement"}}}"##,
    ),
    ("sample.adb", "ada", b"procedure Sample is begin null; end Sample;\n"),
    ("written.tf", "hcl", b"written = { nested = 1 }\n"),
    ("written.d", "d", b"module sample; void measure(int value) {}\n"),
    ("written.zig", "zig", b"pub fn written() void { var value: u8 = 1; _ = &value; }\n"),
    ("written.cr", "crystal", b"class Written\n  def value\n    1\n  end\nend\n"),
    ("written.cue", "cue", b"package sample\nparent: {child: string}\n"),
    ("written.pony", "pony", b"class Written\n  fun ref value(): U32 => 1\n"),
    ("written.fish", "fish", b"function measure; echo value; end\n"),
    ("written.nim", "nim", b"proc measure(value: int): int = value\n"),
    ("written.clj", "clojure", b"(ns written) (defn measure [value] value)\n"),
    ("written.rkt", "racket", b"#lang racket/base\n(define (measure value) value)\n"),
    ("written.vhdl", "vhdl", b"entity Written is port (Clock : in bit); end Written;\n"),
        ("schema.graphql", "graphql", b"type Query { value: String }\n"),
    ("sample.ex", "elixir", b"defmodule Sample do\n def value, do: 1\nend\n"),
    ("schema.proto", "protobuf", b"syntax = \"proto3\"; message Record { string value = 1; }\n"),
    ("schema.thrift", "thrift", b"struct Record { 1: string value; }\n"),
    ("schema.capnp", "capnp", b"struct Item { value @0 :Text; }\n"),
    ("written.v", "coq", b"(* marker *)\r\nDefinition written_value : nat := 1.\r\nLemma statement : True. Proof. exact I. Qed.\r\n"),
    ("source.v", "v", b"module written\nstruct Box { value int }\nfn measure(value int) int { return value }\n"),
    ("written.v", "verilog", b"module Written(input wire clk); wire value; endmodule\n"),
    ("written.sv", "systemverilog", b"interface Written(input logic clk); logic value; endinterface\n"),
    ("written.e", "eiffel", b"class BOX\nfeature\n value: INTEGER\nend\n"),
    ("written.cmake", "cmake", b"function(Written value)\nset(local ${value})\nendfunction()\n"),
    ("written.jl", "julia", b"module Written\nmeasure(value::Int) = value + 1\nend\n"),
    ("written.ml", "ocaml", b"let increment x = x + 1\n"),
    ("written.mli", "ocaml-interface", b"val increment : int -> int\n"),
    ("written.scm", "scheme", b"(define (measure value) (+ value 1))\n"),
    ("written.xml", "xml", b"<root><item value=\"plain\"/><item value='other'>text</item></root>"),
    ("written.dtd", "dtd", b"<!ELEMENT root EMPTY>"),
    ("written.wgsl", "wgsl", b"fn Written(Value: f32) -> f32 { return Value; }\n"),
    ("written.hlsl", "hlsl", b"float Written(float Value) { return Value; }\n"),
    ("written.glsl", "glsl", b"float Written(float Value) { return Value; }\n"),
    ("written.asm", "assembly", b"Written PROC\nnop\nWritten ENDP\n"),
    ("written.lisp", "common-lisp", b"(defun written (value) value)\n"),
    ("Sample.pas", "pascal", b"unit Sample; interface procedure Measure(Value: Integer); implementation procedure Measure(Value: Integer); begin end; end.\n"),
    ("sample.cls", "apex", b"public class Written { public Integer Read(Integer Value) { return Value; } }\n"),
    ("sample.sas", "sas", b"function Measure(Value); return Value; endsub;\n"),
    ("sample.pks", "plsql", b"create or replace package Sample as\nprocedure Adjust(Value in number);\nend Sample;\n/\n"),
    (
        "sample.f90",
        "fortran",
        b"module Sample\ncontains\nsubroutine Measure(Value)\ninteger :: Value\nend subroutine Measure\nend module Sample\n",
    ),
    (
        "Sample.fs",
        "fsharp",
        b"module Sample\nlet measure value = value\n",
    ),
    (
        "Sample.fsi",
        "fsharp-signature",
        b"module Sample\nval measure: int -> int\n",
    ),
    (
        "sample-fixed.cbl",
        "cobol-fixed",
        b"000100 IDENTIFICATION DIVISION.\n000200 PROGRAM-ID. SAMPLE.\n000300 PROCEDURE DIVISION.\n000400     STOP RUN.\n",
    ),
    (
        "sample-free.cbl",
        "cobol-free",
        b"IDENTIFICATION DIVISION.\nPROGRAM-ID. SAMPLE.\nPROCEDURE DIVISION.\n    STOP RUN.\n",
    ),
    (
        "Sample.hs",
        "haskell",
        b"module Sample where\npick :: Int -> Int\npick 0 = 1\npick value = value\n",
    ),
    (
        "measure.bas",
        "vba",
        b"Public Function Measure(ByVal value As Long) As Long\nMeasure = value\nEnd Function\n",
    ),
    (
        "sample.groovy",
        "groovy",
        b"class Sample { int read(int value) { value } }\n",
    ),
    (
        "sample.pm",
        "perl",
        b"package Sample; sub sample ($value) { return $value; }\n",
    ),
    (
        "sample.bas",
        "visual-basic-classic",
        b"Attribute VB_Name = \"Sample\"\nSub Run()\nEnd Sub\n",
    ),
    (
        "measure.m",
        "matlab",
        b"function result = measure(value)\nresult = value;\nend\n",
    ),
    (
        "sample.nix",
        "nix",
        b"let identity = value: value; in identity 1",
    ),
    (
        "sample.m",
        "objective-c",
        b"@interface Sample\n- (int)read:(int)value;\n@end\n",
    ),
    (
        "view.astro",
        "astro",
        b"---\nconst heading: string = 'Guide';\n---\n<main>{heading}</main>",
    ),
    (
        "sample.md",
        "markdown",
        b"# Guide\n\n[entry]: module.rs\n\n## Usage\nRead [entry].\n",
    ),
    (
        "sample.psm1",
        "powershell",
        b"function Read-Entry { param([string]$Name); return $Name }",
    ),
    (
        "sample.dart",
        "dart",
        b"class Store { int read(int value) => value; }",
    ),
    (
        "sample.scala",
        "scala",
        b"object Store { def read(value: Int) = value }",
    ),
    (
        "sample.sol",
        "solidity",
        b"contract Sample { event Changed(uint value); }",
    ),
    ("sample.R", "r", b"sample <- function(value) value\n"),
    ("sample.sql", "sql", b"CREATE TABLE sample (id INT);"),
    ("sample.html", "html", b"<main id='sample'>text</main>"),
    ("sample.yaml", "yaml", b"name: sample\n"),
    ("sample.toml", "toml", b"name = 'sample'\n"),
    ("sample.json", "json", br#"{"name":"sample"}"#),
    ("sample.jsonc", "jsonc", br#"{/*comment*/"name":"sample",}"#),
    ("sample.sh", "bash", b"sample() { :; }\n"),
    (
        "sample.lua",
        "lua",
        b"local function sample(value) return value end\n",
    ),
    ("sample.rs", "rust", b"fn sample() {}\n"),
    ("sample.rb", "ruby", b"def sample\n nil\nend\n"),
    ("sample.swift", "swift", b"func sample() {}\n"),
    ("sample.css", "css", b".sample { color: red; }\n"),
    ("sample.py", "python", b"def sample():\n    return None\n"),
    (
        "sample.js",
        "javascript",
        b"function sample() { return null; }\n",
    ),
    (
        "Sample.java",
        "java",
        b"class Sample { void sample() {} }\n",
    ),
    ("sample.go", "go", b"package sample\nfunc Sample() {}\n"),
    ("sample.ts", "typescript", b"function sample(): void {}\n"),
    ("sample.c", "c", b"int sample(void) { return 0; }\n"),
    (
        "sample.cpp",
        "cpp",
        b"namespace sample { int value() { return 0; } }\n",
    ),
    ("Sample.cs", "csharp", b"class Sample { void Run() {} }\n"),
    (
        "sample.kt",
        "kotlin",
        b"class Sample { fun run(): Unit {} }\n",
    ),
    (
        "sample.php",
        "php",
        b"<?php class Sample { public function run(): void {} }\n",
    ),
    ("written.abap", "abap", b"iNtErFaCe ZiF_Mixed PuBlIc. mEtHoDs ReNdEr. eNdInTeRfAcE."),
    ("written.as", "actionscript", b"package api { public class Owner { public function run():void { function nested():void {} } public function get value():String { return \"written\"; } public function set value(next:String):void { trace(next); } } public function free():void {} public interface IValue { function get value():String; function set value(next:String):void; } }"),
    ("written.hack", "hack", b"namespace First; interface Contract { public function read(): void; } class Owner { public function __construct() {} public function run(): void { foreach (vec[1] as $item) { $this->run(); } } } namespace Second; function utility(): void {}"),
    ("written.hbs", "handlebars", b"{{item.name}}{{#each values as |item|}}{{{item.name}}}{{#with item.value as |item|}}{{~{item.name}~}}{{/with}}{{#noop}}{{{item.name}}}{{/noop}}{{item.name}}{{/each}}{{item.name}}"),
    ("written.n3", "n3", b"@prefix var: <urn:vars:> .\r\n{ @forAll <#X>, var:y . <#X> var:p var:y . } => { @forSome <#X> . <#X> var:q true . } .\r\n{ @forAll <#X> . <#X> var:p false . } <= { @forSome <#X> . <#X> var:q false . } .\r\n"),
    ("written.nu", "nu", b"def \"complete task\" [] { [] }\ndef \"launch task\" [ticket: string@\"complete task\"] { do {|other| print $ticket } }\n"),
    ("written.rq", "sparql", b"PREFIX ex: <urn:example:>\r\nSELECT ?ordinary (1 AS # comment\r\n ?same) WHERE { BIND(\"AS ?fake\" AS ?inner) { SELECT (3 AS ?same) WHERE {} } ?s ex:p ?ordinary . }\r\nSELECT (4 AS $same) WHERE {}\r\nSELECT (5 AS ?0) WHERE { BIND(6 AS $1) }\r\n# SELECT (0 AS ?commented) WHERE {}\r\n"),
    ("written.trig", "trig", b"@prefix ex: <https://example.test/> .\nGRAPH ex:g { ex:s ex:p ex:o . }\nex:g { ex:s ex:p ex:o }\n_:blank { }\n[] { }\n{ ex:s ex:p ex:o }\n{ }\n"),
    ("written.ttl", "turtle", b"@prefix ex: <https://first.example/> .\nPREFIX ex: <https://second.example/>\n@prefix : <https://default.example/> .\nex:s ex:p ex:o .\n"),
    ("written.tsp", "typespec", "// 🌐 physical byte offsets\r\nnamespace Sample.Models;\r\nmodel First { value: string; }\r\nmodel Second { value?: string; }\r\ninterface Store { read(id: string): First; copy is Store.read; }\r\nop read(id: string): First;\r\nop copy is read;\r\n".as_bytes()),
    ("written.vto", "vento", b"{{ function greet(name = \"x\") }}{{ set message = name }}{{ message |> toUpperCase }}{{ /function }}"),
    ("written.vb", "visual-basic-dotnet", b"Public Class Owner\n<StructLayout(LayoutKind.Sequential)>\nPublic Class Child\nPublic Value As Integer\nEnd Class\nPublic Shared Function Check(ByVal handle As Integer) As <MarshalAs(UnmanagedType.Bool)> Boolean\nReturn True\nEnd Function\nEnd Class\n"),
    ("written.q", "q", b"owned:{[value](string value)}\n"),
    ("written.ron", "ron", b"[None, (field: 1), Wrap((field: 2)), (), (field: 3)]"),
    ("written.wesl", "wesl", b"import package::math::value;\nfn apply(amount: f32) -> f32 { return amount; }\n"),
    ("written.gyp", "gyp", include_bytes!("fixtures/gyp/binding-deno.gyp")),
    ("written.dql", "dql", include_bytes!("../../../native-grammars/dql/tests/fixtures/suite01.dql")),
    ("written.html.erb", "erb", include_bytes!("../../../tests/native-grammars/fixtures/erb/layout_render_object.erb")),
    ("written.nt", "ntriples", "_:same<https://example.test/p>\"λ😀\"@EN .\n_:same <https://example.test/p> _:same .\n".as_bytes()),
    ("written.nq", "nquads", "_:same <p:> \"λ😀\"@EN <urn:graph#fragment> .\n_:same <p:> _:same _:same .\n<s:> <p:> \"typed\"^^<urn:datatype> .\n".as_bytes()),
    ("written-dgraph.nq", "nquads-dgraph", b"<alice><status>\"\\xFF\".\n<alice><follows><bob>.\n<alice><follows><bob>.\n"),

];

#[test]
fn deferred_queries_preserve_every_audited_language_and_normalized_ir() {
    let eager = Arc::new(TreeSitterProvider::new(config()).expect("complete query audit succeeds"));
    let deferred = Arc::new(
        TreeSitterProvider::new_deferred(config()).expect("deferred provider metadata validates"),
    );
    let registry = GrammarRegistry::audited().expect("audited grammar metadata validates");
    assert_eq!(eager.capabilities(), deferred.capabilities());
    assert_eq!(
        CASES
            .iter()
            .map(|(_, language, _)| *language)
            .collect::<BTreeSet<_>>(),
        registry
            .descriptors()
            .iter()
            .map(|entry| entry.language().as_str())
            .collect()
    );
    for (name, language, source) in CASES {
        let (parsed, analyzed) = assert_parity(&eager, &deferred, name, language, source);
        assert_added_profile_evidence(&parsed, &analyzed, name, language, source);
        if language == "starlark" {
            let document = analyzed.document();
            for (name, kind) in [
                ("DOCKER_REGISTRY_URL", rootlight_ir::EntityKind::Variable),
                ("image_registry", rootlight_ir::EntityKind::Function),
                ("registry", rootlight_ir::EntityKind::Parameter),
                ("selected", rootlight_ir::EntityKind::Variable),
                ("REGISTERED_REGISTRY", rootlight_ir::EntityKind::Variable),
            ] {
                assert_eq!(
                    document
                        .entities
                        .iter()
                        .filter(|entity| entity.language == "starlark"
                            && entity.canonical_name == name
                            && entity.kind == kind)
                        .count(),
                    1,
                    "{name}"
                );
            }
            for name in ["DOCKER_REGISTRY_URL", "registry", "selected"] {
                assert_resolved_occurrence(&analyzed, language, name, OccurrenceRole::Reference);
            }
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && matches!(site.target, OccurrenceTarget::Resolved { .. })
                        && site.syntax_kind.starts_with("starlark."))
                    .count(),
                3
            );
            assert!(
                document
                    .relations
                    .iter()
                    .all(|relation| relation.predicate != rootlight_ir::RelationPredicate::Calls)
            );
        }

        if language == "cuda" {
            for name in ["kernel", "launch", "scalar"] {
                assert_entity(&analyzed, language, name);
                assert_written_definition(&parsed, source, name.as_bytes());
            }
            assert_resolved_occurrence(&analyzed, language, "scalar", OccurrenceRole::Read);
            assert_resolved_occurrence(&analyzed, language, "kernel", OccurrenceRole::CallSite);
        } else if language == "liquid" {
            assert_entity(&analyzed, language, "item");
            assert_written_definition(&parsed, source, b"item");
            assert_resolved_occurrence(&analyzed, language, "item", OccurrenceRole::Read);
        } else if language == "idris" {
            for name in ["global", "reader"] {
                assert_entity(&analyzed, language, name);
                assert_written_definition(&parsed, source, name.as_bytes());
            }
        } else if language == "pug" {
            for name in ["input", "type", "disabled"] {
                assert_entity(&analyzed, language, name);
                assert_written_definition(&parsed, source, name.as_bytes());
            }
        } else if language == "modelica" {
            assert_entity(&analyzed, language, "measure");
            assert_entity(&analyzed, language, "value");
            assert!(
                parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.syntax_kind().as_str()
                        == "modelica.input_parameter.declaration")
            );
            assert_written_definition(&parsed, source, b"measure");
            assert_written_definition(&parsed, source, b"value");
        } else if language == "json-schema" {
            for name in ["Measurement", "value", "result"] {
                assert_entity(&analyzed, language, name);
                assert_written_definition(&parsed, source, name.as_bytes());
            }
            assert!(
                parsed
                    .facts()
                    .iter()
                    .any(|fact| fact.syntax_kind().as_str() == "json_schema.field.declaration")
            );
            let document = analyzed.document();
            let model = document
                .entities
                .iter()
                .find(|entity| entity.canonical_name == "Measurement")
                .unwrap();
            let field = document
                .entities
                .iter()
                .find(|entity| entity.canonical_name == "value")
                .unwrap();
            let owner = document
                .entities
                .iter()
                .find(|entity| entity.canonical_name == "result")
                .unwrap();
            for (predicate, subject, object) in [
                (
                    rootlight_ir::RelationPredicate::Contains,
                    model.id,
                    field.id,
                ),
                (
                    rootlight_ir::RelationPredicate::UsesType,
                    owner.id,
                    model.id,
                ),
            ] {
                assert!(
                    document
                        .relations
                        .iter()
                        .any(|edge| edge.predicate == predicate
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(subject)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(object))
                );
            }
        }
    }
    let (parsed, analyzed) = assert_parity(
        &eager,
        &deferred,
        "view.tsx",
        "typescript",
        b"export function View() { return <main>ready</main>; }\n",
    );
    assert!(
        parsed
            .facts()
            .iter()
            .any(|fact| fact.syntax_kind().as_str() == "typescript.function.declaration"),
        "TSX syntax labels: {:?}",
        parsed
            .facts()
            .iter()
            .map(|fact| fact.syntax_kind().as_str())
            .collect::<BTreeSet<_>>()
    );
    assert!(
        analyzed
            .document()
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "View")
    );
}

#[test]
fn deferred_embedded_queries_preserve_child_languages_and_host_evidence() {
    let eager = Arc::new(TreeSitterProvider::new(config()).expect("complete query audit succeeds"));
    let deferred = Arc::new(TreeSitterProvider::new_deferred(config()).unwrap());
    let (_, html) = assert_parity(
        &eager,
        &deferred,
        "view.html",
        "html",
        b"<main><script>function client(value) { return value; }</script><style>.card { color: red; }</style></main>",
    );
    assert_entity(&html, "javascript", "client");
    assert_entity(&html, "css", ".card");
    let (_, astro) = assert_parity(
        &eager,
        &deferred,
        "view.astro",
        "astro",
        b"---\nfunction server(value: string) { return value; }\n---\n<style>.card { color: red; }</style><main>{(() => { const local = 1; return local; })()}</main>",
    );
    assert_entity(&astro, "typescript", "server");
    assert_entity(&astro, "typescript", "local");
    assert_entity(&astro, "css", ".card");
    let (markdown, analysis) = assert_parity(
        &eager,
        &deferred,
        "guide.md",
        "markdown",
        b"# Guide *emphasis*\n\n[entry](guide.md)\n\n```python\ndef fenced(value):\n    return value\n```\n",
    );
    assert!(markdown.facts().iter().any(|fact| {
        fact.syntax_kind()
            .as_str()
            .starts_with("markdown.inline_parsed.")
    }));
    assert_entity(&analysis, "python", "fenced");
    for output in [&html, &astro, &analysis] {
        assert_eq!(output.document().files.len(), 1);
        for entity in &output.document().entities {
            if let Some(source) = &entity.evidence.source {
                assert_eq!(source.span().file(), output.document().files[0].id);
            }
        }
    }
}

#[test]
fn deferred_cancellation_preserves_reasons_and_commits_no_provider_state() {
    let fixture = Fixture::new("cancelled.py", b"def retained(value):\n    return value\n");
    let budget = limits();
    let request = fixture.request("python", &budget);
    let provider = TreeSitterProvider::new_deferred(config()).unwrap();
    let initial = provider.stats();
    for reason in [
        CancellationReason::ClientRequest,
        CancellationReason::ParentCancelled,
        CancellationReason::DeadlineExceeded,
        CancellationReason::Shutdown,
        CancellationReason::ResourceLimit,
    ] {
        let cancellation = deadline();
        cancellation.cancel(reason);
        assert_eq!(
            execute_parse(&provider, &request, MEMORY_POLICY, &cancellation),
            Err(AdapterError::Cancelled { reason })
        );
        assert_eq!(
            provider.required_syntax_fact_count(&request, &cancellation),
            Err(AdapterError::Cancelled { reason })
        );
        assert_eq!(
            provider
                .execute_with_previous(
                    &request,
                    None,
                    &[],
                    settings(),
                    MEMORY_POLICY,
                    &cancellation,
                )
                .unwrap_err(),
            AdapterError::Cancelled { reason }
        );
        assert_eq!(provider.stats(), initial);
    }
    assert_eq!(
        execute_parse(
            &provider,
            &request,
            MEMORY_POLICY,
            &Cancellation::with_deadline(Instant::now()),
        ),
        Err(AdapterError::Cancelled {
            reason: CancellationReason::DeadlineExceeded
        })
    );
    assert_eq!(provider.stats(), initial);
    let recovered = execute_parse(&provider, &request, MEMORY_POLICY, &deadline()).unwrap();
    assert_eq!(
        recovered.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(!recovered.facts().is_empty());
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn deferred_admission_rejects_invalid_requests_before_retaining_state() {
    let fixture = Fixture::new("admission.rs", b"fn admitted() {}\n");
    let budget = limits();
    let request = fixture.request("rust", &budget);
    let unsupported = fixture.request("unregistered", &budget);
    let provider = TreeSitterProvider::new_deferred(config()).unwrap();
    let initial = provider.stats();
    for (request, memory_policy, cancellation, error) in [
        (
            &request,
            MemoryAdmissionPolicy::RequireHardOrAccounted,
            deadline(),
            RequestError::MemoryEnforcementUnavailable,
        ),
        (
            &unsupported,
            MEMORY_POLICY,
            deadline(),
            RequestError::UnsupportedLanguage,
        ),
    ] {
        assert_eq!(
            execute_parse(&provider, request, memory_policy, &cancellation),
            Err(AdapterError::RejectedRequest(error))
        );
        assert_eq!(provider.stats(), initial);
    }
    assert!(
        !execute_parse(&provider, &request, MEMORY_POLICY, &Cancellation::new())
            .unwrap()
            .facts()
            .is_empty()
    );
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn shared_deferred_queries_do_not_share_provider_cache_or_incremental_identity() {
    let fixture = Fixture::new("identity.rs", b"fn owned() {}\n");
    let budget = limits();
    let request = fixture.request("rust", &budget);
    let first = TreeSitterProvider::new_deferred(config()).unwrap();
    let second = TreeSitterProvider::new_deferred(config()).unwrap();
    let initial = first
        .execute_with_previous(&request, None, &[], settings(), MEMORY_POLICY, &deadline())
        .unwrap();
    let previous = initial.previous().expect("first provider retains its tree");
    let first_stats = first.stats();
    assert_eq!(first_stats.cache.entries, 1);
    assert_eq!(second.stats().cache.entries, 0);
    assert_eq!(second.stats().pooled_parsers, 0);
    let unrelated = second
        .execute_with_previous(
            &request,
            Some(previous),
            &[],
            settings(),
            MEMORY_POLICY,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        unrelated.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::Provider)
    );
    assert_eq!(unrelated.output(), initial.output());
    assert_eq!(first.stats(), first_stats);
    assert_eq!(second.stats().cache.entries, 1);
    let reused = first
        .execute_with_previous(
            &request,
            Some(previous),
            &[],
            settings(),
            MEMORY_POLICY,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        reused.reuse_status(),
        ReuseStatus::Reused { changed_ranges: 0 }
    );
    assert_eq!(reused.output(), initial.output());
    assert_eq!(first.stats().checked_out_parsers, 0);
    assert_eq!(second.stats().checked_out_parsers, 0);
}

fn assert_parity(
    eager: &Arc<TreeSitterProvider>,
    deferred: &Arc<TreeSitterProvider>,
    name: &str,
    language: &str,
    source: &[u8],
) -> (ParseOutput, AnalysisOutput) {
    let fixture = Fixture::new(name, source);
    let budget = limits();
    let request = fixture.request(language, &budget);
    let parsed = execute_parse(deferred.as_ref(), &request, MEMORY_POLICY, &deadline())
        .unwrap_or_else(|error| panic!("deferred {language}: {error}"));
    let eager_parsed = execute_parse(eager.as_ref(), &request, MEMORY_POLICY, &deadline())
        .unwrap_or_else(|error| panic!("eager {language}: {error}"));
    assert_eq!(parsed, eager_parsed, "parser parity for {name}");
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete,
        "{name}"
    );
    assert!(!parsed.facts().is_empty(), "{name}");
    assert_eq!(
        deferred
            .required_syntax_fact_count(&request, &deadline())
            .unwrap(),
        eager
            .required_syntax_fact_count(&request, &deadline())
            .unwrap(),
        "preflight parity for {name}",
    );
    let analyzed = analyze(deferred, &fixture, language, &budget);
    let eager_analyzed = analyze(eager, &fixture, language, &budget);
    assert_eq!(analyzed, eager_analyzed, "normalized IR parity for {name}");
    (parsed, analyzed)
}

fn assert_added_profile_evidence(
    parsed: &ParseOutput,
    analyzed: &AnalysisOutput,
    path: &str,
    language: &str,
    source: &[u8],
) {
    let names: &[(&str, &[u8])] = match language {
        "abap" => &[("zif_mixed", b"ZiF_Mixed"), ("render", b"ReNdEr")],
        "actionscript" => &[("Owner", b"Owner"), ("run", b"run")],
        "gyp" => &[("node_addon", b"node_addon")],
        "hack" => &[("Owner", b"Owner"), ("utility", b"utility")],
        "handlebars" => &[("item", b"item")],
        "n3" => &[("var", b"var"), ("<#X>", b"<#X>")],
        "nu" => &[
            ("complete task", b"complete task"),
            ("launch task", b"launch task"),
            ("ticket", b"ticket"),
        ],
        "llvm" => &[("@entry", b"@entry")],
        "q" => &[("owned", b"owned"), ("value", b"value")],
        "slang" => &[("adjust", b"adjust")],
        "svelte" => &[
            ("main", b"main"),
            ("class", b"class"),
            ("Panel", b"Panel"),
            ("title", b"title"),
        ],
        "jsonnet" => &[
            ("BASE", b"BASE"),
            ("choose", b"choose"),
            ("value", b"value"),
            ("selected", b"selected"),
        ],
        "starlark" => &[
            ("DOCKER_REGISTRY_URL", b"DOCKER_REGISTRY_URL"),
            ("image_registry", b"image_registry"),
            ("registry", b"registry"),
            ("selected", b"selected"),
            ("REGISTERED_REGISTRY", b"REGISTERED_REGISTRY"),
        ],
        "ron" => &[("field", b"field")],
        "sparql" => &[("ex", b"ex"), ("same", b"?same")],
        "trig" | "turtle" => &[("ex", b"ex")],
        "typespec" => &[("First", b"First"), ("Store", b"Store")],
        "vento" => &[
            ("greet", b"greet"),
            ("name", b"name"),
            ("message", b"message"),
        ],
        "visual-basic-dotnet" => &[("Owner", b"Owner"), ("Check", b"Check")],
        "wesl" => &[("apply", b"apply"), ("amount", b"amount")],
        _ => &[],
    };
    for (canonical, written) in names {
        assert_profile_definition(parsed, analyzed, source, language, canonical, written);
    }
    let document = analyzed.document();
    if language == "llvm" {
        assert_llvm_written_evidence(parsed, analyzed, source);
    }
    if language == "ron" {
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == rootlight_ir::EntityKind::Property
                    && entity.canonical_name == "field")
                .count(),
            3
        );
    } else if language == "gyp" {
        assert!(document.entities.iter().any(|entity| {
            entity.kind == rootlight_ir::EntityKind::BuildTarget
                && entity.canonical_name == "node_addon"
        }));
        assert_native_count(parsed, "gyp.source_path.reference", 1);
    } else if language == "erb" {
        assert_native_count(parsed, "erb.output_ruby_parsed.expression", 2);
        assert_native_count(parsed, "erb.statement_ruby_parsed.expression", 1);
        let modules: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.language == "erb" && entity.kind == rootlight_ir::EntityKind::Module
            })
            .collect();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].canonical_name, path);
        assert_eq!(
            modules[0].evidence.source,
            document.files[0].evidence.source
        );
        assert_profile_definition(parsed, analyzed, source, "ruby", "customer", b"customer");
        assert_resolved_occurrence(analyzed, "ruby", "customer", OccurrenceRole::Read);
        assert!(!document.entities.iter().any(|entity| {
            entity.language == "ruby"
                && matches!(
                    entity.kind,
                    rootlight_ir::EntityKind::Function | rootlight_ir::EntityKind::Method
                )
        }));
    } else if language == "dql" {
        assert_native_count(parsed, "dql.operation.expression", 1);
        let envelopes: Vec<_> = document
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::DQL_QUERY_NAMESPACE)
            .collect();
        assert_eq!(envelopes.len(), 1);
        let query = rootlight_ir::decode_dql_query_envelope(envelopes[0]).unwrap();
        assert_eq!(
            Some(query.source()),
            document.files[0].evidence.source.as_ref()
        );
        query
            .verify_source_text(std::str::from_utf8(source).unwrap())
            .unwrap();
        assert_eq!(
            query
                .nodes()
                .iter()
                .filter(|node| node.role == rootlight_ir::DqlNodeKind::Operation)
                .count(),
            1
        );
        assert_eq!(query.nodes().iter().filter(|node| node.role == (rootlight_ir::DqlNodeKind::Root { aggregation: false })).count(), 2);
        assert_data_has_no_software_definitions(analyzed);
    } else if matches!(language, "ntriples" | "nquads" | "nquads-dgraph") {
        let (count, format) = match language {
            "ntriples" => (2, rootlight_ir::RdfStatementFormat::NTriples),
            "nquads" => (3, rootlight_ir::RdfStatementFormat::NQuads),
            "nquads-dgraph" => (3, rootlight_ir::RdfStatementFormat::NQuadsDgraph),
            _ => unreachable!(),
        };
        assert_native_count(parsed, &format!("{language}.statement.expression"), count);
        let envelopes: Vec<_> = document
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::RDF_STATEMENT_NAMESPACE)
            .collect();
        assert_eq!(envelopes.len(), count);
        let file = document.files[0].evidence.source.as_ref().unwrap();
        let mut spans = BTreeSet::new();
        for envelope in envelopes {
            let statement = rootlight_ir::decode_rdf_statement_envelope(envelope).unwrap();
            assert_eq!(statement.format(), format);
            let reference = statement.source();
            assert_eq!(reference.repository(), file.repository());
            assert_eq!(reference.generation(), file.generation());
            assert_eq!(reference.content_hash(), content_hash(source));
            assert_eq!(reference.span().file(), file.span().file());
            let span = reference.span();
            assert!(spans.insert((span.start_byte(), span.end_byte())));
            statement
                .verify_source_text(
                    std::str::from_utf8(
                        &source[usize::try_from(span.start_byte()).unwrap()
                            ..usize::try_from(span.end_byte()).unwrap()],
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        assert_data_has_no_software_definitions(analyzed);
    }
}

fn assert_native_count(parsed: &ParseOutput, label: &str, expected: usize) {
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.syntax_kind().as_str() == label)
            .count(),
        expected,
        "native evidence for {label}"
    );
}

fn assert_data_has_no_software_definitions(analyzed: &AnalysisOutput) {
    // Typed query and statement evidence does not imply software declarations.
    assert!(analyzed.document().entities.is_empty());
    assert!(
        analyzed
            .document()
            .occurrences
            .iter()
            .all(|site| site.role != OccurrenceRole::Definition)
    );
}

fn assert_profile_definition(
    parsed: &ParseOutput,
    analyzed: &AnalysisOutput,
    source: &[u8],
    language: &str,
    canonical: &str,
    written: &[u8],
) {
    assert_written_definition(parsed, source, written);
    let document = analyzed.document();
    let file = document.files[0].evidence.source.as_ref().unwrap();
    assert!(
        document.entities.iter().any(|entity| {
            entity.language == language
                && entity.canonical_name == canonical
                && document.occurrences.iter().any(|site| {
                    let span = site.source.span();
                    site.role == OccurrenceRole::Definition
                        && site.target == OccurrenceTarget::Resolved { symbol: entity.id }
                        && site.source.repository() == file.repository()
                        && site.source.generation() == file.generation()
                        && span.file() == file.span().file()
                        && site.source.content_hash() == content_hash(source)
                        && site.syntactic_text_hash == content_hash(written)
                        && source.get(
                            usize::try_from(span.start_byte()).unwrap()
                                ..usize::try_from(span.end_byte()).unwrap(),
                        ) == Some(written)
                })
        }),
        "missing source-owned {language} Definition for {canonical}"
    );
}

fn assert_written_definition(parsed: &ParseOutput, source: &[u8], name: &[u8]) {
    assert!(
        parsed.facts().iter().any(|fact| {
            fact.syntax_kind().as_str().ends_with(".definition")
                && source.get(
                    usize::try_from(fact.span().start_byte()).unwrap()
                        ..usize::try_from(fact.span().end_byte()).unwrap(),
                ) == Some(name)
        }),
        "written definition {:?}",
        std::str::from_utf8(name).unwrap()
    );
}

fn analyze(
    provider: &Arc<TreeSitterProvider>,
    fixture: &Fixture,
    language: &str,
    limits: &AnalysisLimits,
) -> AnalysisOutput {
    let parser: Arc<dyn ParseProvider> = provider.clone();
    let analyzer = TreeSitterAnalyzer::new(
        parser,
        ProducerIdentity::new("deferred-contract", "1.0", content_hash(b"same-config")).unwrap(),
        LanguageId::new(language).unwrap(),
        "reviewed-query-contract",
        content_hash(b"same-binary"),
    )
    .unwrap();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        LanguageId::new(language).unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        BuildContextIdentity::new(content_hash(b"same-build")),
        limits,
    )
    .unwrap()
    .with_generated_status(false);
    execute_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MEMORY_POLICY,
        &deadline(),
    )
    .unwrap_or_else(|error| panic!("normalized {language}: {error}"))
}

fn assert_entity(output: &AnalysisOutput, language: &str, name: &str) {
    assert!(
        output
            .document()
            .entities
            .iter()
            .any(|entity| { entity.language == language && entity.canonical_name == name }),
        "missing {language} entity {name}"
    );
}

fn assert_resolved_occurrence(
    output: &AnalysisOutput,
    language: &str,
    name: &str,
    role: OccurrenceRole,
) {
    let document = output.document();
    let target = document
        .entities
        .iter()
        .find(|entity| entity.language == language && entity.canonical_name == name)
        .unwrap();
    assert!(
        document.occurrences.iter().any(|site| {
            site.role == role && site.target == OccurrenceTarget::Resolved { symbol: target.id }
        }),
        "missing {language} {role:?} to {name}"
    );
}

fn settings() -> ParserSettings {
    ParserSettings::new(1024).unwrap()
}

fn config() -> RuntimeConfig {
    RuntimeConfig::new(
        MAX_SOURCE_BYTES,
        MAX_NODES,
        MAX_DEPTH,
        32,
        64,
        1,
        2 * 1024 * 1024,
        settings(),
    )
    .unwrap()
}

fn limits() -> AnalysisLimits {
    let batch = BatchThresholds::new(128, 1024 * 1024, 32, 128 * 1024).unwrap();
    let stream = StreamLimits::new(
        128,
        MAX_NODES,
        16 * 1024 * 1024,
        128,
        128 * 1024,
        4 * 1024 * 1024,
        batch,
    )
    .unwrap();
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        MAX_NODES,
        MAX_DEPTH,
        32,
        16 * 1024 * 1024,
        stream.clone(),
        stream,
        IrLimits::default(),
    )
    .unwrap()
}

fn deadline() -> Cancellation {
    Cancellation::with_deadline(Instant::now().checked_add(Duration::from_secs(30)).unwrap())
}

struct Fixture {
    _temporary: TempDir,
    snapshot: SourceSnapshot,
    source: SourceRef,
}

impl Fixture {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let temporary = tempdir_in(std::env::current_dir().unwrap()).unwrap();
        fs::write(temporary.path().join(name), bytes).unwrap();
        let repository_id = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".parse().unwrap();
        let repository = RepositoryRoot::open(repository_id, temporary.path()).unwrap();
        let snapshot = repository
            .snapshot(
                &RelativePath::parse(Path::new(name)).unwrap(),
                u64::try_from(MAX_SOURCE_BYTES).unwrap(),
            )
            .unwrap();
        let source = SourceRef::new(
            repository_id,
            "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
                .parse()
                .unwrap(),
            SourceSpan::new(snapshot.file(), 0, u64::try_from(bytes.len()).unwrap()).unwrap(),
            snapshot.content_hash(),
            None,
        );
        Self {
            _temporary: temporary,
            snapshot,
            source,
        }
    }

    fn request<'a>(&'a self, language: &str, limits: &'a AnalysisLimits) -> ParseRequest<'a> {
        ParseRequest::new(
            GenerationBoundSnapshot::new(&self.snapshot, &self.source).unwrap(),
            LanguageId::new(language).unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            limits,
        )
        .unwrap()
    }
}

fn assert_llvm_written_evidence(parsed: &ParseOutput, analyzed: &AnalysisOutput, source: &[u8]) {
    for (label, count) in [
        ("llvm.file.module", 1),
        ("llvm.function.declaration", 1),
        ("llvm.external_function.declaration", 1),
        ("llvm.header.signature", 2),
        ("llvm.name.definition", 1),
        ("llvm.declared_name.definition", 1),
    ] {
        assert_native_count(parsed, label, count);
    }
    let document = analyzed.document();
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.language == "llvm"
                && entity.kind == rootlight_ir::EntityKind::Function)
            .count(),
        2
    );
    for (name, role, label) in [
        ("@entry", OccurrenceRole::Definition, "llvm.name.definition"),
        (
            "@\"external name\"",
            OccurrenceRole::Declaration,
            "llvm.declared_name.definition",
        ),
    ] {
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.language == "llvm" && entity.canonical_name == name)
            .unwrap();
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.target == OccurrenceTarget::Resolved { symbol: entity.id })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(site.role, role);
        assert_eq!(site.syntax_kind, label);
        assert_eq!(site.source.content_hash(), content_hash(source));
        let span = site.source.span();
        assert_eq!(
            source.get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()
            ),
            Some(name.as_bytes())
        );
        assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
    }
    assert!(document.occurrences.iter().all(|site| !matches!(
        site.role,
        OccurrenceRole::Reference
            | OccurrenceRole::Read
            | OccurrenceRole::Write
            | OccurrenceRole::CallSite
    )));
    assert!(
        document
            .relations
            .iter()
            .all(|edge| edge.predicate == rootlight_ir::RelationPredicate::Contains)
    );
    for domain in [
        rootlight_ir::FactDomain::Entities,
        rootlight_ir::FactDomain::Occurrences,
        rootlight_ir::FactDomain::Relations,
    ] {
        assert!(document.skipped_regions.iter().any(|gap| gap.domain == domain && gap.detail == "llvm-ir-ssa-control-flow-calls-types-linkage-attributes-and-metadata-unavailable"));
    }
    assert_ne!(
        analyzed.report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn llvm_eager_deferred_and_retained_artifact_keep_exact_definition_and_declaration_roles() {
    let source = include_bytes!("fixtures/llvm/primitives.ll");
    let fixture = Fixture::new("written.ll", source);
    let budget = limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        LanguageId::new("llvm").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        BuildContextIdentity::new(content_hash(b"same-build")),
        &budget,
    )
    .unwrap()
    .with_generated_status(false);
    let mut previous = None;
    for deferred in [false, true] {
        let provider = Arc::new(
            if deferred {
                TreeSitterProvider::new_deferred(config())
            } else {
                TreeSitterProvider::new(config())
            }
            .unwrap(),
        );
        let parsed = execute_parse(
            provider.as_ref(),
            &input.to_parse_request(),
            MEMORY_POLICY,
            &deadline(),
        )
        .unwrap();
        let demand = provider
            .required_syntax_fact_count(&input.to_parse_request(), &deadline())
            .unwrap();
        let parser: Arc<dyn ParseProvider> = provider.clone();
        let analyzer = TreeSitterAnalyzer::new(
            parser,
            ProducerIdentity::new("deferred-contract", "1.0", content_hash(b"same-config"))
                .unwrap(),
            LanguageId::new("llvm").unwrap(),
            "reviewed-query-contract",
            content_hash(b"same-binary"),
        )
        .unwrap();
        let (fresh, artifact) = analyzer
            .analyze_and_capture(
                &input,
                ExtensionSupport::default(),
                MEMORY_POLICY,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            demand
        );
        let replay = analyzer
            .analyze_from_artifact(
                &input,
                &artifact,
                ExtensionSupport::default(),
                MEMORY_POLICY,
                &deadline(),
            )
            .unwrap();
        assert_eq!(fresh.document(), replay.document());
        assert_eq!(fresh.report(), replay.report());
        assert_llvm_written_evidence(&parsed, &replay, source);
        if let Some(previous) = previous {
            assert_eq!(fresh, previous);
        }
        previous = Some(fresh);
        assert_eq!(provider.stats().checked_out_parsers, 0);
    }
}
