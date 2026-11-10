//! Public contract tests for bounded parsing and provider-owned incremental reuse.
//!
//! Fixtures use real VFS snapshots so source identity, included ranges, cache
//! eviction, malformed input, and cancellation cross the complete SDK boundary.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::{
    AdapterError, AnalysisLimits, BatchThresholds, EncodingId, GenerationBoundSnapshot,
    IncludedRange, LanguageId, MemoryAdmissionPolicy, MemoryAdmissionStatus, ParseRequest,
    RequestError, ResourceKind, SinkError, StreamLimits, SyntaxFactKind, execute_parse,
};
use rootlight_adapter_treesitter::{
    GrammarRegistry, ParserSettings, ReuseInvalidation, ReuseStatus, RuntimeConfig, SourceEdit,
    TreeSitterProvider,
};
use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::content_hash;
use rootlight_ir::{CoverageStatus, IrLimits, SourceRef, SourceSpan};
use rootlight_vfs::{RelativePath, RepositoryRoot, SourceSnapshot};
use tempfile::{TempDir, tempdir_in};

const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;

#[test]
fn incremental_executor_accepts_optional_deadlines_and_explicit_memory_admission() {
    let fixture = Fixture::new("admission.rs", b"fn admitted() {}\n");
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).expect("settings are bounded");
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );

    assert!(matches!(
        provider.execute_with_previous(
            &request,
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::RequireHardOrAccounted,
            &Cancellation::new(),
        ),
        Err(AdapterError::RejectedRequest(
            RequestError::MemoryEnforcementUnavailable
        ))
    ));
    assert_eq!(provider.stats().cache.entries, 0);

    let output = provider
        .execute_with_previous(
            &request,
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &Cancellation::new(),
        )
        .expect("explicit unavailable-enforcement fallback admits incremental parsing");
    assert_eq!(
        output.output().memory_admission(),
        MemoryAdmissionStatus::UnavailableEnforcementFallback
    );
    assert!(output.previous().is_some());
}

#[test]
fn every_audited_grammar_parses_a_clean_representative_file() {
    let cases: [(&str, &str, &[u8]); 128] = [
        ("written.jsonnet", "jsonnet", include_bytes!("fixtures/jsonnet/primitives.jsonnet")),
        ("written.ll", "llvm", include_bytes!("fixtures/llvm/primitives.ll")),
        ("view.svelte", "svelte", include_bytes!("fixtures/svelte/primitives.svelte")),
        ("shader.slang", "slang", include_bytes!("fixtures/slang/primitives.slang")),
        ("written.bzl", "starlark", include_bytes!("fixtures/starlark/primitives.bzl")),
        (
            "interface.abap",
            "abap",
            include_bytes!("../../../tests/native-grammars/fixtures/abap/zif_abapgit_gui_renderable.intf.abap"),
        ),
        (
            "IHook.as",
            "actionscript",
            include_bytes!("../../../third_party/tree-sitter-actionscript-0.1.0/tests/fixtures/actionscript/IHook.as"),
        ),
        (
            "binding.gyp",
            "gyp",
            include_bytes!("fixtures/gyp/binding-deno.gyp"),
        ),
        (
            "written.hack",
            "hack",
            b"function text(): string {\n  $a = <<<BODY\nhello $name\nBODY;\n  return <<<'END'\nclass Hidden {}\nEND;\n}\n",
        ),
        (
            "symcount.q",
            "q",
            include_bytes!("../../../third_party/tree-sitter-q-0.2.12/tests/fixtures/torq/symcount.q"),
        ),
        (
            "template.vto",
            "vento",
            include_bytes!("../../../tests/native-grammars/fixtures/vento/badly_formatted.vto"),
        ),
        (
            "written.vb",
            "visual-basic-dotnet",
            b"Public Class Owner\nPublic Sub Run(ByVal Value As Integer)\nDim text As String = \"Class Fake\"\n' Public Sub Hidden()\nEnd Sub\nEnd Class\n",
        ),
        ("native.dql", "dql", b"{ q(func: uid(1)) { name } }"),
        ("written.erb", "erb", b"<p><%= value %></p>\n"),
        ("written.hbs", "handlebars", b"<p>{{value}}</p>\n"),
        ("written.n3", "n3", b"@prefix ex: <urn:example:> . ex:s ex:p ex:o .\n"),
        ("written.nt", "ntriples", b"<s:><p:><o:>.\n"),
        ("written.nu", "nu", b"def written [value: string] { $value }\n"),
        ("written.ron", "ron", b"(value: 1)\n"),
        ("written.rq", "sparql", b"SELECT ?s WHERE { ?s ?p ?o }\n"),
        ("written.trig", "trig", b"@prefix ex: <urn:example:> . ex:g { ex:s ex:p ex:o . }\n"),
        ("written.ttl", "turtle", b"@prefix ex: <urn:example:> . ex:s ex:p ex:o .\n"),
        ("written.tsp", "typespec", b"model Written { value: string; }\n"),
        ("written.wesl", "wesl", b"fn written(value: f32) -> f32 { return value; }\n"),
        ("written.nq", "nquads", b"<s:><p:><o:><g:>.\n"),
        ("native.nq", "nquads-dgraph", b"<alice><follows><bob>.\n"),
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
        ("written.chpl", "chapel", b"module Written { proc measure(value: int) { return value; } }\n"),
        ("written.qs","qsharp",b"namespace Written { operation Measure(value : Int) : Unit { External(value); } }\n"),
        ("written.sml", "standard-ml", b"fun measure value = value;\n"),
        ("written.wat", "webassembly", b"(module $written (func $measure (param $value i32) local.get $value))\n"),
    ("written.mojo", "mojo", b"struct Written:\n    var value: Int\n"),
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
        ("written.jl", "julia", b"module Written\nmeasure(value) = value\nend\n"),
        ("written.cmake", "cmake", b"function(Written value)\nset(local ${value})\nendfunction()\n"),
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
    ];
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);

    let registry = GrammarRegistry::audited().expect("audited registry initializes");
    assert_eq!(
        cases
            .iter()
            .map(|(_, language, _)| *language)
            .collect::<BTreeSet<_>>(),
        registry
            .descriptors()
            .iter()
            .map(|entry| entry.language().as_str())
            .collect::<BTreeSet<_>>()
    );

    for (name, language, source) in cases {
        let fixture = Fixture::new(name, source);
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
            &deadline(Duration::from_secs(30)),
        )
        .expect("audited representative syntax parses");
        assert_eq!(
            output.report().coverage().status(),
            CoverageStatus::Complete,
            "{language} should parse completely"
        );
        if language == "llvm" {
            for (kind, label, count) in [
                (SyntaxFactKind::Module, "llvm.file.module", 1),
                (SyntaxFactKind::Declaration, "llvm.function.declaration", 1),
                (
                    SyntaxFactKind::Declaration,
                    "llvm.external_function.declaration",
                    1,
                ),
                (SyntaxFactKind::Signature, "llvm.header.signature", 2),
                (SyntaxFactKind::Occurrence, "llvm.name.definition", 1),
                (
                    SyntaxFactKind::Occurrence,
                    "llvm.declared_name.definition",
                    1,
                ),
            ] {
                assert_eq!(
                    output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == label)
                        .count(),
                    count,
                    "{label}"
                );
            }
            for (label, name) in [
                ("llvm.name.definition", b"@entry".as_slice()),
                (
                    "llvm.declared_name.definition",
                    b"@\"external name\"".as_slice(),
                ),
            ] {
                let fact = output
                    .facts()
                    .iter()
                    .find(|fact| fact.syntax_kind().as_str() == label)
                    .unwrap();
                assert_eq!(
                    source.get(
                        usize::try_from(fact.span().start_byte()).unwrap()
                            ..usize::try_from(fact.span().end_byte()).unwrap()
                    ),
                    Some(name)
                );
            }
        }
        if language == "slang" {
            for (kind, syntax, count) in [
                (SyntaxFactKind::Module, "slang.native_slang.file.module", 1),
                (SyntaxFactKind::Declaration, "slang.function.declaration", 1),
                (SyntaxFactKind::Occurrence, "slang.name.definition", 1),
                (
                    SyntaxFactKind::Signature,
                    "slang.native_slang.root_context.signature",
                    1,
                ),
                (
                    SyntaxFactKind::Signature,
                    "slang.native_slang.function_context.signature",
                    1,
                ),
            ] {
                assert_eq!(
                    output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    count,
                    "{syntax}"
                );
            }
        }
        if language == "svelte" {
            for (kind, syntax, count) in [
                (SyntaxFactKind::Module, "svelte.file.module", 1),
                (SyntaxFactKind::Declaration, "svelte.element.declaration", 2),
                (
                    SyntaxFactKind::Declaration,
                    "svelte.attribute.declaration",
                    2,
                ),
                (SyntaxFactKind::Occurrence, "svelte.tag_name.definition", 2),
                (
                    SyntaxFactKind::Occurrence,
                    "svelte.attribute_name.definition",
                    2,
                ),
            ] {
                assert_eq!(
                    output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    count,
                    "{syntax}"
                );
            }
        }
        if language == "jsonnet" {
            for (kind, label, count) in [
                (SyntaxFactKind::Module, "jsonnet.file.module", 1),
                (
                    SyntaxFactKind::Declaration,
                    "jsonnet.function.declaration",
                    1,
                ),
                (
                    SyntaxFactKind::Declaration,
                    "jsonnet.parameter.declaration",
                    1,
                ),
                (
                    SyntaxFactKind::Declaration,
                    "jsonnet.variable.declaration",
                    2,
                ),
                (SyntaxFactKind::Signature, "jsonnet.header.signature", 1),
                (
                    SyntaxFactKind::Signature,
                    "jsonnet.lexical_context.signature",
                    1,
                ),
                (
                    SyntaxFactKind::Signature,
                    "jsonnet.binding_context.signature",
                    1,
                ),
                (SyntaxFactKind::Occurrence, "jsonnet.name.definition", 4),
                (SyntaxFactKind::Occurrence, "jsonnet.module.reference", 2),
                (SyntaxFactKind::Occurrence, "jsonnet.local.reference", 2),
            ] {
                assert_eq!(
                    output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == label)
                        .count(),
                    count,
                    "{label}"
                );
            }
        }
        if language == "starlark" {
            for (kind, syntax, expected) in [
                (
                    SyntaxFactKind::Declaration,
                    "starlark.function.declaration",
                    1,
                ),
                (
                    SyntaxFactKind::Declaration,
                    "starlark.parameter.declaration",
                    1,
                ),
                (
                    SyntaxFactKind::Declaration,
                    "starlark.variable.declaration",
                    3,
                ),
                (SyntaxFactKind::Occurrence, "starlark.name.definition", 5),
                (SyntaxFactKind::Occurrence, "starlark.module.reference", 1),
                (SyntaxFactKind::Occurrence, "starlark.local.reference", 2),
            ] {
                assert_eq!(
                    output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    expected,
                    "{syntax}"
                );
            }
        }
        assert!(output.diagnostics().is_empty());
    }
}

#[test]
fn graphql_nested_capture_depth_is_admitted_by_the_strict_sdk_report() {
    let source = b"scalar ID\ntype User { friend(limit: ID): [User!]! }\nquery Read($id: ID!) { user(id: $id) { friend(limit: $id) { id } } }\n";
    let fixture = Fixture::new("depth.graphql", source);
    let limits = limits(MAX_SOURCE_BYTES, 4096, 128);
    let provider = provider(MAX_SOURCE_BYTES, 4096, 128, 2 * 1024 * 1024);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "graphql",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &Cancellation::new(),
    )
    .unwrap();
    let observed = output
        .facts()
        .iter()
        .map(rootlight_adapter_sdk::SyntaxFact::depth)
        .max()
        .unwrap_or(0);
    assert!(observed >= 4);
    assert!(output.report().resources().max_syntax_depth() >= observed);
    assert!(output.report().resources().max_syntax_depth() <= 128);
}

#[test]
fn capnp_nested_capture_depth_is_admitted_by_the_strict_sdk_report() {
    let source = b"struct Box { struct Inner { field @0 :List(Box); } }\ninterface Service { get @0 (input: Box) -> (output: Box); }\n";
    let fixture = Fixture::new("depth.capnp", source);
    let limits = limits(MAX_SOURCE_BYTES, 4096, 128);
    let provider = provider(MAX_SOURCE_BYTES, 4096, 128, 2 * 1024 * 1024);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "capnp",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &Cancellation::new(),
    )
    .unwrap();
    let observed = output
        .facts()
        .iter()
        .map(rootlight_adapter_sdk::SyntaxFact::depth)
        .max()
        .unwrap_or(0);
    assert!(observed >= 4);
    assert!(output.report().resources().max_syntax_depth() >= observed);
    assert!(output.report().resources().max_syntax_depth() <= 128);
}

#[test]
fn clean_malformed_and_invalid_utf8_are_error_tolerant_and_source_free() {
    let clean = Fixture::new("clean.rs", b"fn main() {}\n");
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let clean_request = request(&clean.snapshot, &clean.source, &limits, "rust", Vec::new());

    let output = execute_parse(
        &provider,
        &clean_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("clean syntax commits");
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(output.diagnostics().is_empty());

    let malformed = Fixture::new("malformed.rs", b"fn broken( {\n");
    let malformed_request = request(
        &malformed.snapshot,
        &malformed.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &malformed_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("malformed syntax preserves a partial result");
    assert_eq!(output.report().coverage().status(), CoverageStatus::Unknown);
    assert_eq!(output.diagnostics().len(), 1);
    assert_eq!(
        output.diagnostics()[0].code().as_str(),
        "syntax-error-recovery"
    );

    let invalid = Fixture::new("invalid.rs", &[b'f', b'n', b' ', 0xff]);
    let invalid_request = request(
        &invalid.snapshot,
        &invalid.source,
        &limits,
        "rust",
        Vec::new(),
    );
    assert!(matches!(
        execute_parse(
            &provider,
            &invalid_request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(Duration::from_secs(30))
        ),
        Err(AdapterError::ProviderFailed { code }) if code.as_str() == "invalid-utf8"
    ));
}

#[test]
fn included_ranges_report_the_unparsed_file_gap() {
    let fixture = Fixture::new(
        "ranges.rs",
        b"fn first() {}\nthis is not rust\nfn second() {}\n",
    );
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let end = u64::try_from(b"fn first() {}\n".len()).expect("fixture range fits");
    let included = IncludedRange::new(
        SourceSpan::new(fixture.snapshot.file(), 0, end).expect("range is ordered"),
        LanguageId::new("rust").expect("language is valid"),
    );
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        vec![included],
    );

    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("included range parses");
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert_eq!(
        output.report().coverage().covered_source_bytes(),
        usize::try_from(end).expect("fixture range fits usize")
    );
    assert_eq!(output.report().coverage().skipped_regions(), 1);
}

#[test]
fn markdown_inline_ranges_do_not_expand_across_unadmitted_source() {
    let source = b"[first](one.md) PRIVATE [second](two.md)\n";
    let fixture = Fixture::new("ranges.md", source);
    let limits = limits(MAX_SOURCE_BYTES, 4096, 64);
    let provider = provider(MAX_SOURCE_BYTES, 4096, 64, 2 * 1024 * 1024);
    let included: Vec<_> = [(0, 15), (23, 39)]
        .into_iter()
        .map(|(start, end)| {
            IncludedRange::new(
                SourceSpan::new(fixture.snapshot.file(), start, end).unwrap(),
                LanguageId::new("markdown").unwrap(),
            )
        })
        .collect();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "markdown",
        included,
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .unwrap();
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert!(output.facts().iter().all(|fact| {
        let span = fact.span();
        (span.start_byte() >= 23 || span.end_byte() <= 15)
            && fact.syntax_kind().as_str() != "markdown.inline_parsed.signature"
    }));
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn partial_traversal_does_not_count_absolute_included_range_offsets_as_coverage() {
    let mut source = vec![b' '; 100];
    source.extend_from_slice(b"fn ranged() {}\n".repeat(6).as_slice());
    source.resize(200, b' ');
    let fixture = Fixture::new("offset-range.rs", &source);
    let included = IncludedRange::new(
        SourceSpan::new(fixture.snapshot.file(), 100, 200).expect("range is ordered"),
        LanguageId::new("rust").expect("language is valid"),
    );
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);

    for (max_nodes, max_depth, expected_code) in [
        (1, 64, "syntax-node-limit"),
        (1024, 1, "syntax-depth-limit"),
    ] {
        let limits = limits(MAX_SOURCE_BYTES, max_nodes, max_depth);
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            "rust",
            vec![included.clone()],
        );
        let output = execute_parse(
            &provider,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(Duration::from_secs(30)),
        )
        .expect("bounded included range commits");

        assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
        assert_eq!(output.report().coverage().covered_source_bytes(), 0);
        assert_eq!(output.diagnostics()[0].code().as_str(), expected_code);
    }
}

#[test]
fn incremental_edit_reuses_only_an_exact_previous_identity() {
    let fixture = Fixture::new("incremental.rs", b"fn one() {}\n");
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).expect("settings are bounded");
    let first_request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let cancellation = deadline(Duration::from_secs(30));
    let first = provider
        .execute_with_previous(
            &first_request,
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("initial parse succeeds");
    let previous = first
        .previous()
        .expect("initial tree fits the cache")
        .clone();

    let updated = fixture.rewrite(b"fn two() {}\n");
    let second_request = request(
        &updated.snapshot,
        &updated.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let edit = SourceEdit::new(3, 6, "two").expect("edit is ordered");
    let second = provider
        .execute_with_previous(
            &second_request,
            Some(&previous),
            &[edit],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("incremental parse succeeds");

    assert!(matches!(second.reuse_status(), ReuseStatus::Reused { .. }));
    assert_eq!(
        second.reuse_key().previous_content_hash(),
        Some(fixture.source.content_hash())
    );
    assert_eq!(
        second.reuse_key().current_content_hash(),
        updated.source.content_hash()
    );
    assert_eq!(second.reuse_key().edits().len(), 1);
    let edit_identity = second.reuse_key().edits()[0];
    assert_eq!(edit_identity.replacement_bytes(), 3);
    assert_eq!(edit_identity.replacement_hash(), content_hash(b"two"));
    assert!(!format!("{:?}", second.reuse_key()).contains("two"));
    assert_eq!(provider.stats().checked_out_parsers, 0);
    assert_eq!(provider.stats().available_parsers, 1);
}

#[test]
fn fsharp_profiles_invalidate_reuse_without_changing_source_identity() {
    let fixture = Fixture::new(
        "profile.fs",
        b"module Sample\ntype State = | Ready | Done\n",
    );
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).unwrap();
    let mut previous = None;
    for (language, family, expected) in [
        (
            "fsharp",
            rootlight_adapter_treesitter::GrammarFamily::FSharp,
            ReuseStatus::Fresh,
        ),
        (
            "fsharp",
            rootlight_adapter_treesitter::GrammarFamily::FSharp,
            ReuseStatus::Reused { changed_ranges: 0 },
        ),
        (
            "fsharp-signature",
            rootlight_adapter_treesitter::GrammarFamily::FSharpSignature,
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
        (
            "fsharp-signature",
            rootlight_adapter_treesitter::GrammarFamily::FSharpSignature,
            ReuseStatus::Reused { changed_ranges: 0 },
        ),
        (
            "fsharp",
            rootlight_adapter_treesitter::GrammarFamily::FSharp,
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
    ] {
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            language,
            Vec::new(),
        );
        let parsed = provider
            .execute_with_previous(
                &request,
                previous.as_ref(),
                &[],
                settings,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(Duration::from_secs(30)),
            )
            .expect("F# profile parsing succeeds");
        assert_eq!(parsed.reuse_status(), expected);
        assert_eq!(parsed.reuse_key().family(), family);
        assert_eq!(parsed.reuse_key().native_family(), family);
        assert_eq!(
            parsed.reuse_key().current_content_hash(),
            fixture.source.content_hash()
        );
        assert!(parsed.output().diagnostics().is_empty());
        previous = parsed.previous().cloned();
        assert!(previous.is_some());
    }
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn cobol_formats_invalidate_reuse_without_changing_source_identity() {
    let fixture = Fixture::new(
        "format.cbl",
        b"       IDENTIFICATION DIVISION.\n       PROGRAM-ID. SAMPLE.\n       PROCEDURE DIVISION.\n           STOP RUN.\n",
    );
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).unwrap();
    let mut previous = None;
    for (language, family, expected) in [
        (
            "cobol-fixed",
            rootlight_adapter_treesitter::GrammarFamily::CobolFixed,
            ReuseStatus::Fresh,
        ),
        (
            "cobol-fixed",
            rootlight_adapter_treesitter::GrammarFamily::CobolFixed,
            ReuseStatus::Reused { changed_ranges: 0 },
        ),
        (
            "cobol-free",
            rootlight_adapter_treesitter::GrammarFamily::CobolFree,
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
        (
            "cobol-free",
            rootlight_adapter_treesitter::GrammarFamily::CobolFree,
            ReuseStatus::Reused { changed_ranges: 0 },
        ),
        (
            "cobol-fixed",
            rootlight_adapter_treesitter::GrammarFamily::CobolFixed,
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
    ] {
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            language,
            Vec::new(),
        );
        let parsed = provider
            .execute_with_previous(
                &request,
                previous.as_ref(),
                &[],
                settings,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(Duration::from_secs(30)),
            )
            .unwrap();
        assert_eq!(parsed.reuse_status(), expected);
        assert_eq!(parsed.reuse_key().family(), family);
        assert_eq!(parsed.reuse_key().native_family(), family);
        assert_eq!(
            parsed.reuse_key().current_content_hash(),
            fixture.source.content_hash()
        );
        assert!(parsed.output().diagnostics().is_empty());
        previous = parsed.previous().cloned();
        assert!(previous.is_some());
    }
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn complete_source_grammars_reject_included_ranges_before_native_work() {
    let fixture = Fixture::new(
        "ranges.cbl",
        b"       IDENTIFICATION DIVISION.\n       PROGRAM-ID. SAMPLE.\n",
    );
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    for language in [
        "cobol-fixed",
        "cobol-free",
        "sed",
        "idris",
        "cuda",
        "typespec",
        "turtle",
        "n3",
        "sparql",
    ] {
        for ranges in [vec![(0, 29)], vec![(0, 7), (30, 37)]] {
            let ranges = ranges
                .into_iter()
                .map(|(start, end)| {
                    IncludedRange::new(
                        SourceSpan::new(fixture.snapshot.file(), start, end).unwrap(),
                        LanguageId::new(language).unwrap(),
                    )
                })
                .collect();
            let request = request(
                &fixture.snapshot,
                &fixture.source,
                &limits,
                language,
                ranges,
            );
            assert_eq!(
                execute_parse(
                    &provider,
                    &request,
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(Duration::from_secs(30)),
                )
                .unwrap_err(),
                AdapterError::RejectedRequest(RequestError::EmbeddedRangesUnsupported)
            );
            assert_eq!(provider.stats().cache.entries, 0);
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
}

#[test]
fn typescript_dialect_changes_invalidate_native_tree_reuse() {
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).expect("settings are bounded");
    let mut previous = None;
    for (name, expected) in [
        ("view.ts", ReuseStatus::Fresh),
        (
            "view.tsx",
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
        ("view.TSX", ReuseStatus::Reused { changed_ranges: 0 }),
        (
            "view.mts",
            ReuseStatus::Invalidated(ReuseInvalidation::Language),
        ),
    ] {
        let fixture = Fixture::new(name, b"export const value = 1;\n");
        let request = request(
            &fixture.snapshot,
            &fixture.source,
            &limits,
            "typescript",
            Vec::new(),
        );
        let parsed = provider
            .execute_with_previous(
                &request,
                previous.as_ref(),
                &[],
                settings,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(Duration::from_secs(30)),
            )
            .expect("dialect-aware parsing succeeds");
        assert_eq!(parsed.reuse_status(), expected, "{name}");
        assert_eq!(
            parsed.reuse_key().family(),
            rootlight_adapter_treesitter::GrammarFamily::TypeScript
        );
        assert_eq!(
            parsed.reuse_key().native_family(),
            if name.ends_with(".ts") || name.ends_with(".mts") {
                rootlight_adapter_treesitter::GrammarFamily::TypeScript
            } else {
                rootlight_adapter_treesitter::GrammarFamily::JavaScript
            }
        );
        assert!(
            parsed
                .output()
                .facts()
                .iter()
                .all(|fact| fact.syntax_kind().as_str().starts_with("typescript."))
        );
        previous = parsed.previous().cloned();
        assert!(previous.is_some());
    }
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn jsonc_projection_edits_rebuild_and_match_fresh_source_facts() {
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).unwrap();
    let memory = MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback;
    for (old, edited, start, end, replacement, projected) in [
        ("[1,]", "[1]", 2, 3, "", true),
        ("[1]", "[1,]", 2, 2, ",", true),
        ("[1, /*x*/]", "[1, /**/2/*x*/]", 6, 7, "*/2/*x", true),
        ("[1]", "[2]", 1, 2, "2", false),
    ] {
        let fixture = Fixture::new("settings.jsonc", old.as_bytes());
        let first = provider
            .execute_with_previous(
                &request(
                    &fixture.snapshot,
                    &fixture.source,
                    &limits,
                    "jsonc",
                    Vec::new(),
                ),
                None,
                &[],
                settings,
                memory,
                &Cancellation::new(),
            )
            .unwrap();
        let same = provider
            .execute_with_previous(
                &request(
                    &fixture.snapshot,
                    &fixture.source,
                    &limits,
                    "jsonc",
                    Vec::new(),
                ),
                first.previous(),
                &[],
                settings,
                memory,
                &Cancellation::new(),
            )
            .unwrap();
        assert!(matches!(same.reuse_status(), ReuseStatus::Reused { .. }));
        let changed = fixture.rewrite(edited.as_bytes());
        let input = request(
            &changed.snapshot,
            &changed.source,
            &limits,
            "jsonc",
            Vec::new(),
        );
        let incremental = provider
            .execute_with_previous(
                &input,
                first.previous(),
                &[SourceEdit::new(start, end, replacement).unwrap()],
                settings,
                memory,
                &Cancellation::new(),
            )
            .unwrap();
        if projected {
            assert_eq!(
                incremental.reuse_status(),
                ReuseStatus::Invalidated(ReuseInvalidation::FrontendRoute)
            );
        } else {
            assert!(matches!(
                incremental.reuse_status(),
                ReuseStatus::Reused { .. }
            ));
        }
        let fresh = provider
            .execute_with_previous(&input, None, &[], settings, memory, &Cancellation::new())
            .unwrap();
        assert_eq!(
            incremental.output().facts(),
            fresh.output().facts(),
            "{old} -> {edited}"
        );
        assert_eq!(
            incremental.output().diagnostics(),
            fresh.output().diagnostics()
        );
        assert_eq!(incremental.output().report(), fresh.output().report());
    }
}

#[test]
fn jsonc_fragmented_input_rebuilds_edits_and_matches_fresh_facts() {
    let original = "opaque \"\n[1,\nHOST\n]\n";
    let changed = original.replacen("[1,", "[2,", 1);
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).unwrap();
    let memory = MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback;
    let fixture = Fixture::new("settings.jsonc", original.as_bytes());
    let selected = |fixture: &Fixture| {
        ["[1,\n", "]\n"]
            .into_iter()
            .map(|fragment| {
                let start = original.find(fragment).unwrap();
                let span = SourceSpan::new(
                    fixture.source.span().file(),
                    u64::try_from(start).unwrap(),
                    u64::try_from(start + fragment.len()).unwrap(),
                )
                .unwrap();
                IncludedRange::new(span, LanguageId::new("jsonc").unwrap())
            })
            .collect()
    };
    let first = provider
        .execute_with_previous(
            &request(
                &fixture.snapshot,
                &fixture.source,
                &limits,
                "jsonc",
                selected(&fixture),
            ),
            None,
            &[],
            settings,
            memory,
            &Cancellation::new(),
        )
        .unwrap();
    assert!(first.output().diagnostics().is_empty());
    let current = fixture.rewrite(changed.as_bytes());
    let input = request(
        &current.snapshot,
        &current.source,
        &limits,
        "jsonc",
        selected(&current),
    );
    let start = original.find("[1,").unwrap() + 1;
    let incremental = provider
        .execute_with_previous(
            &input,
            first.previous(),
            &[SourceEdit::new(start, start + 1, "2").unwrap()],
            settings,
            memory,
            &Cancellation::new(),
        )
        .unwrap();
    assert_eq!(
        incremental.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::FrontendRoute)
    );
    let fresh = provider
        .execute_with_previous(&input, None, &[], settings, memory, &Cancellation::new())
        .unwrap();
    assert_eq!(incremental.output().facts(), fresh.output().facts());
    assert_eq!(
        incremental.output().diagnostics(),
        fresh.output().diagnostics()
    );
    assert_eq!(incremental.output().report(), fresh.output().report());
}

#[test]
fn matlab_virtual_final_line_ending_preserves_reuse_and_exact_spans() {
    let initial = b"function result = twice(value)\nresult = value * 2";
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let settings = ParserSettings::new(64).expect("settings are bounded");
    let fixture = Fixture::new("twice.m", initial);
    let cancellation = deadline(Duration::from_secs(30));
    let first = provider
        .execute_with_previous(
            &request(
                &fixture.snapshot,
                &fixture.source,
                &limits,
                "matlab",
                Vec::new(),
            ),
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("unterminated final statement parses");
    assert_eq!(
        first.output().report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(
        first
            .output()
            .facts()
            .iter()
            .all(|fact| { usize::try_from(fact.span().end_byte()).unwrap() <= initial.len() })
    );
    let previous = first.previous().expect("initial tree is cached").clone();

    let changed = fixture.rewrite(b"function result = twice(value)\nresult = value * 3");
    let digit = initial.len() - 1;
    let second = provider
        .execute_with_previous(
            &request(
                &changed.snapshot,
                &changed.source,
                &limits,
                "matlab",
                Vec::new(),
            ),
            Some(&previous),
            &[SourceEdit::new(digit, digit + 1, "3").unwrap()],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("body edit reuses the virtual terminator");
    assert!(matches!(second.reuse_status(), ReuseStatus::Reused { .. }));
    assert_eq!(
        second.output().report().coverage().status(),
        CoverageStatus::Complete
    );

    let terminated = changed.rewrite(b"function result = twice(value)\nresult = value * 3\n");
    let third = provider
        .execute_with_previous(
            &request(
                &terminated.snapshot,
                &terminated.source,
                &limits,
                "matlab",
                Vec::new(),
            ),
            second.previous(),
            &[SourceEdit::new(initial.len(), initial.len(), "\n").unwrap()],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("real final newline invalidates the virtual terminator");
    assert_eq!(
        third.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::VirtualLineEnding)
    );
    assert_eq!(
        third.output().report().coverage().status(),
        CoverageStatus::Complete
    );

    let unterminated = terminated.rewrite(b"function result = twice(value)\nresult = value * 3");
    let fourth = provider
        .execute_with_previous(
            &request(
                &unterminated.snapshot,
                &unterminated.source,
                &limits,
                "matlab",
                Vec::new(),
            ),
            third.previous(),
            &[SourceEdit::new(initial.len(), initial.len() + 1, "").unwrap()],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("removing final newline restores virtual termination");
    assert_eq!(
        fourth.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::VirtualLineEnding)
    );
    assert_eq!(
        fourth.output().report().coverage().status(),
        CoverageStatus::Complete
    );
}

#[test]
fn provider_and_parser_settings_mismatches_invalidate_reuse() {
    let fixture = Fixture::new("identity.rs", b"fn identity() {}\n");
    let limits = limits(MAX_SOURCE_BYTES, 1024, 64);
    let first_provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let other_provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let initial_settings = ParserSettings::new(64).expect("settings are bounded");
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let cancellation = deadline(Duration::from_secs(30));
    let initial = first_provider
        .execute_with_previous(
            &request,
            None,
            &[],
            initial_settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("initial parse succeeds");
    let previous = initial.previous().expect("initial tree is cached").clone();

    let provider_mismatch = other_provider
        .execute_with_previous(
            &request,
            Some(&previous),
            &[],
            initial_settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("provider mismatch falls back");
    assert_eq!(
        provider_mismatch.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::Provider)
    );

    let settings_mismatch = first_provider
        .execute_with_previous(
            &request,
            Some(&previous),
            &[],
            ParserSettings::new(128).expect("alternate settings are bounded"),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("settings mismatch falls back");
    assert_eq!(
        settings_mismatch.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::ParserSettings)
    );
}

#[test]
fn incremental_edit_work_is_bounded_before_cloning_or_intermediate_growth() {
    let fixture = Fixture::new("bounded.rs", b"abcdefgh");
    let limits = limits(8, 1024, 64);
    let provider = provider_with_edit_limit(8, 1024, 64, 4, 4096);
    let settings = ParserSettings::new(4).expect("settings fit the source bound");
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let cancellation = deadline(Duration::from_secs(30));
    let initial = provider
        .execute_with_previous(
            &request,
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("initial bounded source parses");
    let previous = initial.previous().expect("initial tree is cached").clone();

    let insertion = SourceEdit::new(0, 0, "x").expect("test insertion is valid");
    assert!(matches!(
        provider.execute_with_previous(
            &request,
            None,
            std::slice::from_ref(&insertion),
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        ),
        Err(AdapterError::ProviderFailed { code })
            if code.as_str() == "incremental-edit-without-previous"
    ));

    let empty_edit = SourceEdit::new(0, 0, "").expect("empty replacement is valid");
    let too_many = vec![empty_edit; 5];
    assert!(matches!(
        provider.execute_with_previous(
            &request,
            Some(&previous),
            &too_many,
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        ),
        Err(AdapterError::ProviderFailed { code }) if code.as_str() == "incremental-edit-limit"
    ));

    let oversized_replacement =
        SourceEdit::new(0, 0, "123456789").expect("replacement offsets are valid");
    assert!(matches!(
        provider.execute_with_previous(
            &request,
            Some(&previous),
            &[oversized_replacement],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        ),
        Err(AdapterError::ProviderFailed { code })
            if code.as_str() == "incremental-replacement-limit"
    ));

    let remove_insertion = SourceEdit::new(0, 1, "").expect("test deletion is valid");
    assert!(matches!(
        provider.execute_with_previous(
            &request,
            Some(&previous),
            &[insertion, remove_insertion],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        ),
        Err(AdapterError::ProviderFailed { code })
            if code.as_str() == "incremental-source-limit"
    ));
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn unrestricted_node_credit_preserves_explicit_request_and_provider_limits() {
    let fixture = Fixture::new("nodes.rs", b"fn retained() { let value = 1; }\n");
    for (requested, configured) in [(2, usize::MAX), (usize::MAX, 2)] {
        let limits = limits(MAX_SOURCE_BYTES, requested, 64);
        let provider = provider(MAX_SOURCE_BYTES, configured, 64, 2 * 1024 * 1024);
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
            &Cancellation::new(),
        );
        if requested > configured {
            assert!(matches!(
                output,
                Err(AdapterError::RejectedRequest(RequestError::ProviderLimit {
                    resource: ResourceKind::SyntaxNodes,
                    observed: usize::MAX,
                    limit: 2,
                }))
            ));
            assert_eq!(provider.stats().cache.entries, 0);
            continue;
        }
        let output = output.unwrap();
        assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
        assert_eq!(output.report().resources().syntax_nodes(), 2);
        assert_eq!(output.diagnostics()[0].code().as_str(), "syntax-node-limit");
        assert!(output.facts().is_empty());
        assert_eq!(provider.stats().cache.entries, 0);
    }
    let limits = limits(MAX_SOURCE_BYTES, usize::MAX, 64);
    let provider = provider(MAX_SOURCE_BYTES, usize::MAX, 64, 2 * 1024 * 1024);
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
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(output.diagnostics().is_empty());
    assert!(output.report().resources().syntax_nodes() > 2);
    assert!(!output.facts().is_empty());
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(
        execute_parse(
            &provider,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .is_err()
    );
}

#[test]
fn node_and_depth_limits_commit_explicit_partial_coverage() {
    let node_fixture = Fixture::new(
        "nodes.rs",
        b"fn main() { let one = 1; let two = 2; let three = 3; }\n",
    );
    let node_limits = limits(MAX_SOURCE_BYTES, 2, 64);
    let node_provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let node_request = request(
        &node_fixture.snapshot,
        &node_fixture.source,
        &node_limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &node_provider,
        &node_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("node-limited parse commits");
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert_eq!(output.diagnostics()[0].code().as_str(), "syntax-node-limit");
    assert!(
        output.facts().is_empty(),
        "partial traversal must not start a structural query scan"
    );
    assert_eq!(output.report().resources().syntax_nodes(), 2);
    assert_eq!(node_provider.stats().cache.entries, 0);

    let deep_fixture = Fixture::new("deep.rs", b"fn main() { (((((((1))))))); }\n");
    let depth_limits = limits(MAX_SOURCE_BYTES, 1024, 2);
    let depth_provider = provider(MAX_SOURCE_BYTES, 1024, 64, 2 * 1024 * 1024);
    let depth_request = request(
        &deep_fixture.snapshot,
        &deep_fixture.source,
        &depth_limits,
        "rust",
        Vec::new(),
    );
    let output = execute_parse(
        &depth_provider,
        &depth_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("depth-limited parse commits");
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert_eq!(
        output.diagnostics()[0].code().as_str(),
        "syntax-depth-limit"
    );
    assert!(
        output.facts().is_empty(),
        "partial traversal must not start a structural query scan"
    );
    assert!(output.report().resources().max_syntax_depth() <= 2);
    assert_eq!(depth_provider.stats().cache.entries, 0);
}

#[test]
fn wide_shallow_sources_preserve_native_work_progress() {
    let text = wide_shallow_fsharp_source();
    assert!(text.len() < MAX_SOURCE_BYTES);

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_fsharp::LANGUAGE_FSHARP.into())
        .unwrap();
    let mut checks = 0usize;
    let mut maximum_offset = 0usize;
    let mut stalled_checks = 0usize;
    let mut maximum_stalled_checks = 0usize;
    let cancellation = deadline(Duration::from_secs(60));
    let mut progress = |state: &tree_sitter::ParseState| {
        if cancellation.check().is_err() {
            return std::ops::ControlFlow::Break(());
        }
        checks += 1;
        if state.current_byte_offset() > maximum_offset {
            maximum_offset = state.current_byte_offset();
            stalled_checks = 0;
        } else {
            stalled_checks += 1;
            maximum_stalled_checks = maximum_stalled_checks.max(stalled_checks);
        }
        std::ops::ControlFlow::Continue(())
    };
    let mut input = |offset: usize, _: tree_sitter::Point| {
        let end = offset.saturating_add(4096).min(text.len());
        text.as_bytes().get(offset..end).unwrap_or_default()
    };
    let tree = parser
        .parse_with_options(
            &mut input,
            None,
            Some(tree_sitter::ParseOptions::new().progress_callback(&mut progress)),
        )
        .unwrap();
    assert!(!tree.root_node().has_error());
    let mut cursor = tree.walk();
    let mut nodes = 0usize;
    let mut depth = 1usize;
    let mut maximum_depth = depth;
    loop {
        nodes += 1;
        maximum_depth = maximum_depth.max(depth);
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                break;
            }
            depth -= 1;
        }
        if depth == 1 {
            break;
        }
    }
    assert!(nodes < 1_048_576);
    assert!(maximum_depth < 16);
    assert!(checks > 16 * 1024);
    assert!(maximum_stalled_checks < 16 * 1024);
    let fixture = Fixture::new("wide-source.fs", text.as_bytes());
    let limits = limits(MAX_SOURCE_BYTES, 1_048_576, 16);
    let provider = TreeSitterProvider::new(
        RuntimeConfig::new(
            MAX_SOURCE_BYTES,
            1_048_576,
            128,
            16,
            64,
            1,
            2 * 1024 * 1024,
            ParserSettings::new(4096).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "fsharp",
        Vec::new(),
    );
    let required = provider
        .required_syntax_fact_count(&request, &deadline(Duration::from_secs(60)))
        .expect("a width-only source fits the requested syntax depth");
    assert!(required > 0);
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(60)),
    )
    .expect("the same width-only request fully parses through the SDK");
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert_eq!(
        output.report().coverage().covered_source_bytes(),
        text.len()
    );
    assert!(output.diagnostics().is_empty());
    assert_eq!(output.report().resources().syntax_nodes(), nodes);
    let start = u64::try_from(text.find("following").unwrap()).unwrap();
    let name = SourceSpan::new(fixture.snapshot.file(), start, start + 9).unwrap();
    assert_eq!(
        output
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == "fsharp.name.definition"
                    && fact.span() == name
            })
            .count(),
        1
    );
    assert_eq!(provider.stats().checked_out_parsers, 0);
}

#[test]
fn node_budget_aborts_parser_work_before_full_tree_materialization() {
    let mut wide_source = b"fn wide() {\n".to_vec();
    wide_source.extend(std::iter::repeat_n(b"let value = 1;\n".as_slice(), 20_000).flatten());
    wide_source.extend_from_slice(b"}\n");
    let wide_fixture = Fixture::new("wide.rs", &wide_source);
    let node_limits = limits(wide_source.len(), 1, 64);
    let node_provider = provider(wide_source.len(), 100_000, 64, 2 * 1024 * 1024);
    let node_request = request(
        &wide_fixture.snapshot,
        &wide_fixture.source,
        &node_limits,
        "rust",
        Vec::new(),
    );

    assert!(matches!(
        execute_parse(
            &node_provider,
            &node_request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(Duration::from_secs(30)),
        ),
        Err(AdapterError::ProviderFailed { code })
            if code.as_str() == "syntax-node-parse-work-limit"
    ));
    assert_eq!(node_provider.stats().cache.entries, 0);
}

#[test]
fn advancing_deep_source_commits_the_inspected_depth_boundary() {
    let mut deep_source = b"fn deep() {".to_vec();
    deep_source.extend(std::iter::repeat_n(b'(', 20_000));
    deep_source.push(b'1');
    deep_source.extend(std::iter::repeat_n(b')', 20_000));
    deep_source.extend_from_slice(b"}\n");
    let deep_fixture = Fixture::new("deep-limit.rs", &deep_source);
    let depth_limits = limits(deep_source.len(), 100_000, 1);
    let depth_provider = provider(deep_source.len(), 100_000, 64, 2 * 1024 * 1024);
    let depth_request = request(
        &deep_fixture.snapshot,
        &deep_fixture.source,
        &depth_limits,
        "rust",
        Vec::new(),
    );

    // Byte progress is not syntax nesting; the finished tree still undergoes
    // depth-bounded inspection before any structural facts can be extracted.
    let output = execute_parse(
        &depth_provider,
        &depth_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("advancing work reaches the independent syntax-depth boundary");
    assert_eq!(output.report().coverage().status(), CoverageStatus::Bounded);
    assert!(output.report().resources().max_syntax_depth() <= 1);
    assert!(output.report().resources().syntax_nodes() <= 100_000);
    assert_eq!(output.report().coverage().covered_source_bytes(), 0);
    assert_eq!(output.diagnostics().len(), 1);
    assert_eq!(
        output.diagnostics()[0].code().as_str(),
        "syntax-depth-limit"
    );
    assert!(output.facts().is_empty());
    assert_eq!(depth_provider.stats().cache.entries, 0);
    assert_eq!(depth_provider.stats().checked_out_parsers, 0);
}

#[test]
fn stalled_native_work_aborts_and_returns_the_parser_for_recovery() {
    let text = wide_shallow_fsharp_source();
    let fixture = Fixture::new("stalled-source.fs", text.as_bytes());
    let limited = limits(MAX_SOURCE_BYTES, 1_048_576, 1);
    let provider = provider(MAX_SOURCE_BYTES, 1_048_576, 128, 2 * 1024 * 1024);
    let limited_request = request(
        &fixture.snapshot,
        &fixture.source,
        &limited,
        "fsharp",
        Vec::new(),
    );
    assert!(matches!(
        execute_parse(
            &provider,
            &limited_request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(Duration::from_secs(60)),
        ),
        Err(AdapterError::ProviderFailed { code })
            if code.as_str() == "syntax-depth-parse-work-limit"
    ));
    assert_eq!(provider.stats().cache.entries, 0);
    assert_eq!(provider.stats().checked_out_parsers, 0);
    assert_eq!(provider.stats().pooled_parsers, 1);
    let recovered = Fixture::new("recovered.fs", b"module Recovered\nlet following = 30\n");
    let recovered_limits = limits(MAX_SOURCE_BYTES, 1_048_576, 16);
    let recovered_request = request(
        &recovered.snapshot,
        &recovered.source,
        &recovered_limits,
        "fsharp",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &recovered_request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect("a stalled native abort does not poison the pooled parser");
    assert_eq!(
        output.report().coverage().status(),
        CoverageStatus::Complete
    );
    assert_eq!(
        output.report().coverage().covered_source_bytes(),
        recovered.snapshot.content().len()
    );
    assert!(output.diagnostics().is_empty());
    assert_eq!(provider.stats().checked_out_parsers, 0);
    assert_eq!(provider.stats().pooled_parsers, 1);
}

#[test]
fn syntax_extraction_rejects_tiny_output_before_partial_identity_materialization() {
    let mut source = b"fn first() {}\n".to_vec();
    source.extend(std::iter::repeat_n(b"fn repeated() {}\n".as_slice(), 5000).flatten());
    let fixture = Fixture::new("output-budget.rs", &source);
    let syntax_batch =
        BatchThresholds::new(128, 128, 8, 4096).expect("syntax batch limits are valid");
    let syntax = StreamLimits::new(8192, 1_048_576, 128, 64, 64 * 1024, 32, syntax_batch)
        .expect("syntax limits are valid");
    let ir_batch =
        BatchThresholds::new(128, 64 * 1024, 8, 4096).expect("IR batch limits are valid");
    let ir = StreamLimits::new(
        64,
        4096,
        4 * 1024 * 1024,
        64,
        64 * 1024,
        128 * 1024,
        ir_batch,
    )
    .expect("IR limits are valid");
    let limits = AnalysisLimits::new(
        source.len(),
        100_000,
        64,
        16,
        8 * 1024 * 1024,
        syntax,
        ir,
        IrLimits::default(),
    )
    .expect("analysis limits are valid");
    let provider = provider(source.len(), 100_000, 64, 2 * 1024 * 1024);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let required = provider
        .required_syntax_fact_count(&request, &deadline(Duration::from_secs(30)))
        .expect("identity demand preflight completes");
    assert!(required > 1);

    let error = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(Duration::from_secs(30)),
    )
    .expect_err("byte-limited extraction must not commit partial identity");

    assert_eq!(
        error,
        AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::RequiredSyntaxFacts,
            observed: required,
            limit: 0,
        })
    );
}

#[test]
fn cache_byte_eviction_invalidates_an_old_handle() {
    let mut first_bytes = b"// ".to_vec();
    first_bytes.extend(std::iter::repeat_n(b'a', 8_000));
    let fixture = Fixture::new("cache.rs", &first_bytes);
    let limits = limits(16 * 1024, 1024, 64);
    let provider = provider(16 * 1024, 1024, 64, 10 * 1024);
    let settings = ParserSettings::new(1024).expect("settings are bounded");
    let first_request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let cancellation = deadline(Duration::from_secs(30));
    let first = provider
        .execute_with_previous(
            &first_request,
            None,
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("first cache parse succeeds");
    let old_handle = first.previous().expect("first entry fits").clone();

    let mut second_bytes = first_bytes.clone();
    second_bytes[3] = b'b';
    let updated = fixture.rewrite(&second_bytes);
    let second_request = request(
        &updated.snapshot,
        &updated.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let edit = SourceEdit::new(3, 4, "b").expect("edit is valid");
    provider
        .execute_with_previous(
            &second_request,
            Some(&old_handle),
            &[edit],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("second cache parse succeeds");
    assert_eq!(provider.stats().cache.entries, 1);

    let third = provider
        .execute_with_previous(
            &second_request,
            Some(&old_handle),
            &[],
            settings,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )
        .expect("evicted handle falls back");
    assert_eq!(
        third.reuse_status(),
        ReuseStatus::Invalidated(ReuseInvalidation::Evicted)
    );
}

#[test]
fn deadline_aborts_a_parser_bomb_and_releases_the_permit() {
    let mut bomb = b"fn bomb() {".to_vec();
    bomb.extend(std::iter::repeat_n(b'(', 3_500_000));
    bomb.extend(std::iter::repeat_n(b')', 3_500_000));
    bomb.extend_from_slice(b"}\n");
    let fixture = Fixture::new("bomb.rs", &bomb);
    let limits = limits(MAX_SOURCE_BYTES, 100_000, 1024);
    let provider = provider(MAX_SOURCE_BYTES, 100_000, 1024, 2 * 1024 * 1024);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "rust",
        Vec::new(),
    );
    let cancellation = deadline(Duration::from_millis(50));

    assert!(matches!(
        execute_parse(
            &provider,
            &request,
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation
        ),
        Err(AdapterError::Cancelled {
            reason: CancellationReason::DeadlineExceeded
        })
    ));
    let stats = provider.stats();
    assert_eq!(stats.checked_out_parsers, 0);
    // A loaded scheduler may expire the deadline before the lazy pool creates
    // its first parser; either outcome must leave every created parser idle.
    assert!(matches!(
        (stats.pooled_parsers, stats.available_parsers),
        (0, 0) | (1, 1)
    ));
}

fn wide_shallow_fsharp_source() -> String {
    let mut text = String::from("module WideSource\n");
    let row = format!("    {}\n", "1; -1; 0; -2; ".repeat(10));
    for index in 0..250 {
        writeln!(&mut text, "let values{index} = [|").unwrap();
        for _ in 0..25 {
            text.push_str(&row);
        }
        text.push_str("    0\n|]\n");
    }
    text.push_str("let following = 30\n");
    text
}

fn provider(
    max_source_bytes: usize,
    max_nodes: usize,
    max_depth: usize,
    cache_bytes: usize,
) -> TreeSitterProvider {
    provider_with_edit_limit(max_source_bytes, max_nodes, max_depth, 64, cache_bytes)
}

fn provider_with_edit_limit(
    max_source_bytes: usize,
    max_nodes: usize,
    max_depth: usize,
    max_incremental_edits: usize,
    cache_bytes: usize,
) -> TreeSitterProvider {
    let settings =
        ParserSettings::new(max_source_bytes.min(1024)).expect("test settings are valid");
    let config = RuntimeConfig::new(
        max_source_bytes,
        max_nodes,
        max_depth,
        16,
        max_incremental_edits,
        1,
        cache_bytes,
        settings,
    )
    .expect("test runtime config is valid");
    TreeSitterProvider::new(config).expect("audited provider initializes")
}

fn limits(max_source_bytes: usize, max_nodes: usize, max_depth: usize) -> AnalysisLimits {
    let batch = BatchThresholds::new(128, 256 * 1024, 8, 4096).expect("batch limits are valid");
    let stream = StreamLimits::new(64, 4096, 4 * 1024 * 1024, 64, 64 * 1024, 128 * 1024, batch)
        .expect("stream limits are valid");
    AnalysisLimits::new(
        max_source_bytes,
        max_nodes,
        max_depth,
        16,
        8 * 1024 * 1024,
        stream.clone(),
        stream,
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
        LanguageId::new(language).expect("test language is valid"),
        EncodingId::new("utf-8").expect("test encoding is valid"),
        included_ranges,
        limits,
    )
    .expect("parse request is valid")
}

fn deadline(duration: Duration) -> Cancellation {
    Cancellation::with_deadline(
        Instant::now()
            .checked_add(duration)
            .expect("test deadline is representable"),
    )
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
        .snapshot(
            relative,
            u64::try_from(MAX_SOURCE_BYTES).expect("limit fits"),
        )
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

#[test]
fn thrift_nested_throws_facts_keep_actual_native_depth_for_strict_admission() {
    let source = b"exception Problem { 1: string reason; } service Store { void ping(1: i64 key) throws (1: Problem problem); }";
    let fixture = Fixture::new("depth.thrift", source);
    let limits = limits(MAX_SOURCE_BYTES, 4096, 128);
    let provider = provider(MAX_SOURCE_BYTES, 4096, 128, 2 * 1024 * 1024);
    let request = request(
        &fixture.snapshot,
        &fixture.source,
        &limits,
        "thrift",
        Vec::new(),
    );
    let output = execute_parse(
        &provider,
        &request,
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &Cancellation::new(),
    )
    .unwrap();
    let observed = output
        .facts()
        .iter()
        .map(rootlight_adapter_sdk::SyntaxFact::depth)
        .max()
        .unwrap_or(0);
    assert!(observed >= 4);
    assert!(output.report().resources().max_syntax_depth() >= observed);
    assert!(output.report().resources().max_syntax_depth() <= 128);
}

#[path = "runtime_contract/sed_native.rs"]
mod sed_native;

#[path = "runtime_contract/nquads_native.rs"]
mod nquads_native;

#[path = "runtime_contract/nquads_dgraph_native.rs"]
mod nquads_dgraph_native;

#[path = "runtime_contract/dql_native.rs"]
mod dql_native;
