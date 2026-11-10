//! Native SDK capture equivalence across every audited grammar/profile.
//! File-backed structural goldens and existing smoke representatives use the
//! same BOM-bearing UTF-8 text; raw UTF-16 evidence is checked independently.
//! Typed IR codecs retain their separate physical-source admission contracts.

use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::{
    AnalysisLimits, BatchThresholds, EncodingId, GenerationBoundSnapshot, LanguageId,
    MemoryAdmissionPolicy, ParseOutput, ParseRequest, StreamLimits, SyntaxFactKind, execute_parse,
};
use rootlight_adapter_treesitter::{
    GrammarRegistry, ParserSettings, RuntimeConfig, TreeSitterProvider,
};
use rootlight_cancel::Cancellation;
use rootlight_ids::content_hash;
use rootlight_ir::{IrLimits, SourceRef, SourceSpan, SourceTextEncoding};
use rootlight_vfs::{RelativePath, RepositoryRoot, SourceSnapshot};
use tempfile::{TempDir, tempdir_in};

const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MEMORY_POLICY: MemoryAdmissionPolicy =
    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback;
const ENCODINGS: [SourceTextEncoding; 2] =
    [SourceTextEncoding::Utf16Le, SourceTextEncoding::Utf16Be];

struct LanguageCase {
    name: &'static str,
    language: &'static str,
    source: &'static str,
}

const CASES: [LanguageCase; 128] = [
    LanguageCase {
        name: "written.jsonnet",
        language: "jsonnet",
        source: include_str!("fixtures/jsonnet/primitives.jsonnet"),
    },
    LanguageCase {
        name: "written.ll",
        language: "llvm",
        source: include_str!("fixtures/llvm/primitives.ll"),
    },
    LanguageCase {
        name: "view.svelte",
        language: "svelte",
        source: include_str!("fixtures/svelte/primitives.svelte"),
    },
    LanguageCase {
        name: "shader.slang",
        language: "slang",
        source: include_str!("fixtures/slang/primitives.slang"),
    },
    LanguageCase {
        name: "written.bzl",
        language: "starlark",
        source: include_str!("fixtures/starlark/primitives.bzl"),
    },
    LanguageCase {
        name: "interface.abap",
        language: "abap",
        source: "iNtErFaCe ZiF_Mixed PuBlIc. mEtHoDs ReNdEr. eNdInTeRfAcE.",
    },
    LanguageCase {
        name: "IHook.as",
        language: "actionscript",
        source: "package api { public class Owner { public function run():void { function nested():void {} } public function get value():String { return \"written\"; } public function set value(next:String):void { trace(next); } } public function free():void {} public interface IValue { function get value():String; function set value(next:String):void; } }",
    },
    LanguageCase {
        name: "written.dql",
        language: "dql",
        source: include_str!("../../../native-grammars/dql/tests/fixtures/suite01.dql"),
    },
    LanguageCase {
        name: "written.html.erb",
        language: "erb",
        source: include_str!(
            "../../../tests/native-grammars/fixtures/erb/layout_render_object.erb"
        ),
    },
    LanguageCase {
        name: "written.gyp",
        language: "gyp",
        source: include_str!("fixtures/gyp/binding-deno.gyp"),
    },
    LanguageCase {
        name: "Node.hack",
        language: "hack",
        source: "namespace First; interface Contract { public function read(): void; } class Owner { public function __construct() {} public function run(): void { foreach (vec[1] as $item) { $this->run(); } } } namespace Second; function utility(): void {}",
    },
    LanguageCase {
        name: "written.hbs",
        language: "handlebars",
        source: "{{item.name}}{{#each values as |item|}}{{{item.name}}}{{#with item.value as |item|}}{{~{item.name}~}}{{/with}}{{#noop}}{{{item.name}}}{{/noop}}{{item.name}}{{/each}}{{item.name}}",
    },
    LanguageCase {
        name: "rules.n3",
        language: "n3",
        source: "@prefix var: <urn:vars:> .\r\n{ @forAll <#X>, var:y . <#X> var:p var:y . } => { @forSome <#X> . <#X> var:q true . } .\r\n{ @forAll <#X> . <#X> var:p false . } <= { @forSome <#X> . <#X> var:q false . } .\r\n",
    },
    LanguageCase {
        name: "written.nq",
        language: "nquads",
        source: "_:same <p:> \"λ😀\"@EN <urn:graph#fragment> .\n_:same <p:> _:same _:same .\n<s:> <p:> \"typed\"^^<urn:datatype> .\n",
    },
    LanguageCase {
        name: "written.nq",
        language: "nquads-dgraph",
        source: "<alice><status>\"\\xFF\".\n<alice><follows><bob>.\n<alice><follows><bob>.\n",
    },
    LanguageCase {
        name: "written.nt",
        language: "ntriples",
        source: "_:same<https://example.test/p>\"λ😀\"@EN .\n_:same <https://example.test/p> _:same .\n",
    },
    LanguageCase {
        name: "written.nu",
        language: "nu",
        source: "def \"complete task\" [] { [] }\ndef \"launch task\" [ticket: string@\"complete task\"] { do {|other| print $ticket } }\n",
    },
    LanguageCase {
        name: "written.q",
        language: "q",
        source: "owned:{[value](string value)}\n",
    },
    LanguageCase {
        name: "written.ron",
        language: "ron",
        source: include_str!("fixtures/ron/simple_data.ron"),
    },
    LanguageCase {
        name: "query.rq",
        language: "sparql",
        source: "PREFIX ex: <urn:example:>\r\nSELECT ?ordinary (1 AS # comment\r\n ?same) WHERE { BIND(\"AS ?fake\" AS ?inner) { SELECT (3 AS ?same) WHERE {} } ?s ex:p ?ordinary . }\r\nSELECT (4 AS $same) WHERE {}\r\nSELECT (5 AS ?0) WHERE { BIND(6 AS $1) }\r\n# SELECT (0 AS ?commented) WHERE {}\r\n",
    },
    LanguageCase {
        name: "written.trig",
        language: "trig",
        source: "@prefix ex: <https://example.test/> .\nGRAPH ex:g { ex:s ex:p ex:o . }\nex:g { ex:s ex:p ex:o }\n_:blank { }\n[] { }\n{ ex:s ex:p ex:o }\n{ }\n",
    },
    LanguageCase {
        name: "written.ttl",
        language: "turtle",
        source: "@prefix ex: <https://first.example/> .\nPREFIX ex: <https://second.example/>\n@prefix : <https://default.example/> .\nex:s ex:p ex:o .\n",
    },
    LanguageCase {
        name: "written.tsp",
        language: "typespec",
        source: "// 🌐 physical byte offsets\r\nnamespace Sample.Models;\r\nmodel First { value: string; }\r\nmodel Second { value?: string; }\r\ninterface Store { read(id: string): First; copy is Store.read; }\r\nop read(id: string): First;\r\nop copy is read;\r\n",
    },
    LanguageCase {
        name: "template.vto",
        language: "vento",
        source: "{{ function greet(name = \"x\") }}{{ set message = name }}{{ message |> toUpperCase }}{{ /function }}",
    },
    LanguageCase {
        name: "original.vb",
        language: "visual-basic-dotnet",
        source: "Public Class Owner\n<StructLayout(LayoutKind.Sequential)>\nPublic Class Child\nPublic Value As Integer\nEnd Class\nPublic Shared Function Check(ByVal handle As Integer) As <MarshalAs(UnmanagedType.Bool)> Boolean\nReturn True\nEnd Function\nEnd Class\n",
    },
    LanguageCase {
        name: "written.wesl",
        language: "wesl",
        source: "import package::math::value;\nfn apply(amount: f32) -> f32 { return amount; }\n",
    },
    LanguageCase {
        name: "written.cu",
        language: "cuda",
        source: "// marker λ😀\r\n__global__ void kernel(int value) {}\r\nvoid launch(int scalar) { int next = scalar * 2; kernel<<<1, 1>>>(next); }\r\n",
    },
    LanguageCase {
        name: "written.liquid",
        language: "liquid",
        source: "{% comment %}marker λ😀{% endcomment %}\r\n{% for item in entries %}{{ item }}{% endfor %}\r\n",
    },
    LanguageCase {
        name: "written.idr",
        language: "idris",
        source: "-- marker λ😀\r\nglobal : Type\r\nglobal = Type\r\nreader : Type\r\nreader = global\r\n",
    },
    LanguageCase {
        name: "written.lean",
        language: "lean",
        source: "-- marker λ😀\r\ndef owned (value : Nat) := value\r\n",
    },
    LanguageCase {
        name: "written.sed",
        language: "sed",
        source: "# marker λ😀\r\n:entry\r\nb entry\r\n",
    },
    LanguageCase {
        name: "written.wl",
        language: "wolfram",
        source: "(* marker λ😀 *)\r\nowned[value_String] := Module[{}, external[value]];\r\n",
    },
    LanguageCase {
        name: "written.pug",
        language: "pug",
        source: "// marker λ😀\r\ninput(type='text', disabled)\r\n",
    },
    LanguageCase {
        name: "written.coffee",
        language: "coffeescript",
        source: "# marker λ😀\r\nclass Written\r\n  measure: ->\r\n    value = 1\r\n    value\r\n",
    },
    LanguageCase {
        name: "Dockerfile",
        language: "dockerfile",
        source: "# marker λ😀\r\nFROM scratch AS written\r\n",
    },
    LanguageCase {
        name: "meson.build",
        language: "meson",
        source: "# marker λ😀\r\nitems = [1]\r\nforeach item : items\r\nendforeach\r\n",
    },
    LanguageCase {
        name: "written.gd",
        language: "gdscript",
        source: "# marker λ😀\r\nclass_name Written\r\nfunc measure():\r\n    return 1\r\n",
    },
    LanguageCase {
        name: "written.chpl",
        language: "chapel",
        source: "// marker λ😀\r\nmodule Written { proc measure(value: int) { return value; } }\r\n",
    },
    LanguageCase {
        name: "written.qs",
        language: "qsharp",
        source: "// marker λ😀\r\nnamespace Written { operation Measure(value : Int) : Unit { External(value); } }\r\n",
    },
    LanguageCase {
        name: "written.sml",
        language: "standard-ml",
        source: "(* marker λ😀 *)\r\nfun measure value = value;\r\n",
    },
    LanguageCase {
        name: "written.wat",
        language: "webassembly",
        source: "(; marker λ😀 ;)\r\n(module $written (func $measure (param $value i32) local.get $value))\r\n",
    },
    LanguageCase {
        name: "written.mojo",
        language: "mojo",
        source: "# marker λ😀\r\nstruct Written:\r\n    var value: Int\r\n",
    },
    LanguageCase {
        name: "written.ring",
        language: "ring",
        source: "# marker λ😀\r\nclass Written\r\nfunc measure value { consume(value) }\r\n",
    },
    LanguageCase {
        name: "written.ha",
        language: "hare",
        source: "// marker λ😀\r\nfn target() void = {};\r\nfn caller() void = { target(); };\r\n",
    },
    LanguageCase {
        name: "written.hx",
        language: "haxe",
        source: "// marker λ😀\r\nclass Written { static function measure() { var value = 1; consume(value); } }\r\n",
    },
    LanguageCase {
        name: "measurement.qml",
        language: "qml",
        source: "// marker λ😀\r\nimport QtQuick\r\nItem { id: root; property int value: 1; function measure() { return value; } }\r\n",
    },
    LanguageCase {
        name: "measurement.mo",
        language: "modelica",
        source: "// marker λ😀\r\nwithin Neutral;\r\nfunction measure\r\n input Real value;\r\n output Real result;\r\nalgorithm\r\n result := value;\r\nend measure;\r\n",
    },
    LanguageCase {
        name: "measurement.schema.json",
        language: "json-schema",
        source: r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","description":"marker λ😀","$defs":{"Measurement":{"type":"object","properties":{"value":{"type":"number"}}}},"properties":{"result":{"$ref":"#/$defs/Measurement"}}}"##,
    },
    LanguageCase {
        name: "sample.adb",
        language: "ada",
        source: "-- marker \u{03bb}\u{1f600}\r\nprocedure Sample is begin null; end Sample;\r\n",
    },
    LanguageCase {
        name: "source.tf",
        language: "hcl",
        source: "# marker \u{03bb}\u{1f600}\r\nwritten = { nested = 1 }\r\n",
    },
    LanguageCase {
        name: "source.d",
        language: "d",
        source: "// marker \u{03bb}\u{1f600}\r\nmodule sample; void measure(int value) {}\r\n",
    },
    LanguageCase {
        name: "source.zig",
        language: "zig",
        source: "// marker \u{03bb}\u{1f600}\r\npub fn written() void { var value: u8 = 1; _ = &value; }\r\n",
    },
    LanguageCase {
        name: "source.cr",
        language: "crystal",
        source: "# marker \u{03bb}\u{1f600}\r\nclass Written\r\n  def value\r\n    1\r\n  end\r\nend\r\n",
    },
    LanguageCase {
        name: "source.cue",
        language: "cue",
        source: "// marker \u{03bb}\u{1f600}\r\npackage sample\r\nparent: {child: string}\r\n",
    },
    LanguageCase {
        name: "source.pony",
        language: "pony",
        source: "// marker \u{03bb}\u{1f600}\r\nclass Written\r\n  fun ref value(): U32 => 1\r\n",
    },
    LanguageCase {
        name: "source.fish",
        language: "fish",
        source: "# marker \u{03bb}\u{1f600}\r\nfunction measure\r\n echo value\r\nend\r\n",
    },
    LanguageCase {
        name: "source.nim",
        language: "nim",
        source: "# marker \u{03bb}\u{1f600}\r\nproc measure(value: int): int = value\r\n",
    },
    LanguageCase {
        name: "written.clj",
        language: "clojure",
        source: "; marker λ😀\r\n(ns written) (defn measure [value] value)\r\n",
    },
    LanguageCase {
        name: "written.rkt",
        language: "racket",
        source: "#lang racket/base\n; marker λ😀\r\n(define (measure value) value)\r\n",
    },
    LanguageCase {
        name: "written.vhdl",
        language: "vhdl",
        source: "-- marker λ😀\r\nentity Written is port (Clock : in bit); end Written;\r\n",
    },
    LanguageCase {
        name: "schema.graphql",
        language: "graphql",
        source: "type Query { value: String }\n",
    },
    LanguageCase {
        language: "elixir",
        name: "sample.ex",
        source: "defmodule Sample do\n def value, do: 1\nend\n",
    },
    LanguageCase {
        name: "schema.proto",
        language: "protobuf",
        source: "// marker λ🙂\r\nsyntax = \"proto3\"; message Record { string value = 1; }\r\n",
    },
    LanguageCase {
        name: "schema.thrift",
        language: "thrift",
        source: "// λ🙂\r\nstruct Record { 1: string value; }\r\n",
    },
    LanguageCase {
        name: "schema.capnp",
        language: "capnp",
        source: "# marker λ😀\r\nstruct Item { value @0 :Text; }\r\n",
    },
    LanguageCase {
        name: "written.v",
        language: "coq",
        source: "(* marker λ😀 *)\r\nDefinition written_value : nat := 1.\r\nLemma statement : True. Proof. exact I. Qed.\r\n",
    },
    LanguageCase {
        name: "source.v",
        language: "v",
        source: "// marker λ😀\r\nmodule written\r\nfn measure(value int) int { return value }\r\n",
    },
    LanguageCase {
        name: "written.v",
        language: "verilog",
        source: "// marker λ😀\r\nmodule Written(input wire clk); wire value; endmodule\r\n",
    },
    LanguageCase {
        name: "written.sv",
        language: "systemverilog",
        source: "// marker λ😀\r\ninterface Written(input logic clk); logic value; endinterface\r\n",
    },
    LanguageCase {
        name: "written.e",
        language: "eiffel",
        source: "-- marker λ😀\r\nclass BOX\r\nfeature\r\n value: INTEGER\r\nend\r\n",
    },
    LanguageCase {
        name: "written.jl",
        language: "julia",
        source: "# marker λ😀\r\nmodule Written\r\nfunction ι(value::Int)\r\n value + 1\r\nend\r\nend\r\n",
    },
    LanguageCase {
        name: "written.cmake",
        language: "cmake",
        source: "function(Written value)\r\nset(local \"${value}\")\r\nmessage([=[  λ😀 literal  ]=])\r\nendfunction()\r\n",
    },
    LanguageCase {
        name: "written.ml",
        language: "ocaml",
        source: "let increment x = x + 1\n",
    },
    LanguageCase {
        name: "written.mli",
        language: "ocaml-interface",
        source: "val increment : int -> int\n",
    },
    LanguageCase {
        name: "written.scm",
        language: "scheme",
        source: "(define (measure value) (+ value 1))\n",
    },
    LanguageCase {
        name: "written.xml",
        language: "xml",
        source: "<root><item value=\"plain\"/><item value='other'>text</item></root>",
    },
    LanguageCase {
        name: "written.dtd",
        language: "dtd",
        source: "<!ELEMENT root EMPTY>",
    },
    LanguageCase {
        name: "written.wgsl",
        language: "wgsl",
        source: "fn Written(Value: f32) -> f32 { return Value; }\n",
    },
    LanguageCase {
        name: "written.hlsl",
        language: "hlsl",
        source: "float Written(float Value) { return Value; }\n",
    },
    LanguageCase {
        name: "written.glsl",
        language: "glsl",
        source: "float Written(float Value) { return Value; }\n",
    },
    LanguageCase {
        name: "written.asm",
        language: "assembly",
        source: "Written PROC\nnop\nWritten ENDP\n",
    },
    LanguageCase {
        name: "written.lisp",
        language: "common-lisp",
        source: "(defun written (value) value)\n",
    },
    LanguageCase {
        name: "Sample.pas",
        language: "pascal",
        source: "unit Sample; interface procedure Measure(Value: Integer); implementation procedure Measure(Value: Integer); begin end; end.\n",
    },
    LanguageCase {
        name: "sample.cls",
        language: "apex",
        source: "public class Written { public Integer Read(Integer Value) { return Value; } }\n",
    },
    LanguageCase {
        name: "sample.sas",
        language: "sas",
        source: "function Measure(Value); return Value; endsub;\n",
    },
    LanguageCase {
        name: "sample.pks",
        language: "plsql",
        source: "create or replace package Sample as\nprocedure Adjust(Value in number);\nend Sample;\n/\n",
    },
    LanguageCase {
        name: "sample.f90",
        language: "fortran",
        source: "module Sample\ncontains\nsubroutine Measure(Value)\ninteger :: Value\nend subroutine Measure\nend module Sample\n",
    },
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
    LanguageCase {
        name: "structural.sh",
        language: "bash",
        source: include_str!("fixtures/structural/bash.sh"),
    },
    LanguageCase {
        name: "structural.css",
        language: "css",
        source: include_str!("fixtures/css.css"),
    },
    LanguageCase {
        name: "Sample.fs",
        language: "fsharp",
        source: include_str!("fixtures/fsharp/structural.fs"),
    },
    LanguageCase {
        name: "Sample.fsi",
        language: "fsharp-signature",
        source: include_str!("fixtures/fsharp/structural.fsi"),
    },
    LanguageCase {
        name: "sample-fixed.cbl",
        language: "cobol-fixed",
        source: "000100 IDENTIFICATION DIVISION.\n000200 PROGRAM-ID. SAMPLE.\n000300 PROCEDURE DIVISION.\n000400     STOP RUN.\n",
    },
    LanguageCase {
        name: "sample-free.cbl",
        language: "cobol-free",
        source: "IDENTIFICATION DIVISION.\nPROGRAM-ID. SAMPLE.\nPROCEDURE DIVISION.\n    STOP RUN.\n",
    },
    LanguageCase {
        name: "Sample.hs",
        language: "haskell",
        source: "module Sample where\npick :: Int -> Int\npick 0 = 1\npick value = value\n",
    },
    LanguageCase {
        name: "measure.bas",
        language: "vba",
        source: "Public Function Measure(ByVal value As Long) As Long\nMeasure = value\nEnd Function\n",
    },
    LanguageCase {
        name: "sample.groovy",
        language: "groovy",
        source: "class Sample { int read(int value) { value } }\n",
    },
    LanguageCase {
        name: "sample.pm",
        language: "perl",
        source: "package Sample; sub sample ($value) { return $value; }\n",
    },
    LanguageCase {
        name: "sample.bas",
        language: "visual-basic-classic",
        source: "Attribute VB_Name = \"Sample\"\nSub Run()\nEnd Sub\n",
    },
    LanguageCase {
        name: "measure.m",
        language: "matlab",
        source: "function result = measure(value)\nresult = value;\nend\n",
    },
    LanguageCase {
        name: "sample.nix",
        language: "nix",
        source: "let identity = value: value; in identity 1",
    },
    LanguageCase {
        name: "sample.m",
        language: "objective-c",
        source: "@interface Sample\n- (int)read:(int)value;\n@end\n",
    },
    LanguageCase {
        name: "view.astro",
        language: "astro",
        source: "---\nconst heading: string = 'Guide';\n---\n<main>{heading}</main>",
    },
    LanguageCase {
        name: "sample.md",
        language: "markdown",
        source: "# Guide\n\n[entry]: module.rs\n\n## Usage\nRead [entry].\n",
    },
    LanguageCase {
        name: "sample.psm1",
        language: "powershell",
        source: "function Read-Entry { param([string]$Name); return $Name }",
    },
    LanguageCase {
        name: "sample.dart",
        language: "dart",
        source: "class Store { int read(int value) => value; }",
    },
    LanguageCase {
        name: "sample.scala",
        language: "scala",
        source: "object Store { def read(value: Int) = value }",
    },
    LanguageCase {
        name: "sample.sol",
        language: "solidity",
        source: "contract Sample { event Changed(uint value); }",
    },
    LanguageCase {
        name: "sample.R",
        language: "r",
        source: "sample <- function(value) value\n",
    },
    LanguageCase {
        name: "sample.sql",
        language: "sql",
        source: "CREATE TABLE sample (id INT);",
    },
    LanguageCase {
        name: "sample.html",
        language: "html",
        source: "<main id='sample'>text</main>",
    },
    LanguageCase {
        name: "sample.yaml",
        language: "yaml",
        source: "name: sample\n",
    },
    LanguageCase {
        name: "sample.toml",
        language: "toml",
        source: "name = 'sample'\n",
    },
    LanguageCase {
        name: "sample.json",
        language: "json",
        source: r#"{"name":"sample"}"#,
    },
    LanguageCase {
        name: "sample.jsonc",
        language: "jsonc",
        source: r#"{/* comment */"name":"sample","values":[1,],}"#,
    },
];

#[test]
fn every_audited_language_preserves_projected_captures_and_original_encoded_evidence() {
    let registry = GrammarRegistry::audited().expect("audited registry initializes");
    let inventory: BTreeSet<_> = CASES.iter().map(|case| case.language).collect();
    assert_eq!(
        inventory.len(),
        CASES.len(),
        "matrix language profiles are unique"
    );
    assert_eq!(
        inventory,
        registry
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.language().as_str())
            .collect::<BTreeSet<_>>(),
        "every audited language/profile needs an explicit neutral fixture"
    );

    let provider = provider();
    let budget = limits();
    for case in &CASES {
        let body = case
            .source
            .strip_prefix('\u{feff}')
            .unwrap_or(case.source)
            .replace("\r\n", "\n")
            .replace('\n', "\r\n");
        let text = format!("\u{feff}{body}");
        let control = Fixture::new(case.name, text.as_bytes());
        let control_output = parse(&provider, &control, &budget, case.language, "utf-8");
        assert_raw_report(&control_output, &control, case.language);
        assert_no_encoding_or_limit_diagnostics(&control_output, case.language);
        let names: &[&str] = match case.language {
            "llvm" => &["@entry", "@\"external name\""],
            "abap" => &["ZiF_Mixed", "ReNdEr"],
            "actionscript" => &["Owner", "run"],
            "erb" => &["customer"],
            "gyp" => &["node_addon"],
            "hack" => &["Contract", "Owner", "utility"],
            "handlebars" => &["item"],
            "n3" => &["var", "<#X>"],
            "nu" => &["ticket"],
            "q" => &["owned", "value"],
            "slang" => &["adjust"],
            "svelte" => &["main", "class", "Panel", "title"],
            "jsonnet" => &["BASE", "choose", "value", "selected"],
            "starlark" => &[
                "DOCKER_REGISTRY_URL",
                "image_registry",
                "registry",
                "selected",
                "REGISTERED_REGISTRY",
            ],
            "ron" => &["\"MyDataAsset\"", "text", "red"],
            "sparql" => &["ex", "?inner"],
            "trig" | "turtle" => &["ex"],
            "typespec" => &["Sample.Models", "First", "value", "read"],
            "vento" => &["greet", "name", "message"],
            "visual-basic-dotnet" => &["Owner", "Check", "handle"],
            "wesl" => &["apply", "amount"],
            "cuda" => &["kernel", "launch", "scalar"],
            "liquid" => &["item"],
            "modelica" => &["measure", "value"],
            "json-schema" => &["Measurement", "value", "result"],
            "pug" => &["input", "type", "disabled"],
            "idris" => &["global", "reader"],
            _ => &[],
        };
        for name in names {
            assert!(
                control_output.facts().iter().any(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str().ends_with(".definition")
                        && text.as_bytes().get(
                            usize::try_from(fact.span().start_byte()).unwrap()
                                ..usize::try_from(fact.span().end_byte()).unwrap(),
                        ) == Some(name.as_bytes())
                }),
                "{} written definition {name}; typespec_control={:?}",
                case.language,
                (case.language == "typespec").then(|| (
                    control.source.content_hash(),
                    control_output.report(),
                    control_output.diagnostics(),
                    control_output
                        .facts()
                        .iter()
                        .map(|fact| {
                            (
                                fact.kind(),
                                fact.syntax_kind().as_str(),
                                fact.span(),
                                fact.parent(),
                                text.get(
                                    usize::try_from(fact.span().start_byte()).unwrap()
                                        ..usize::try_from(fact.span().end_byte()).unwrap(),
                                ),
                            )
                        })
                        .collect::<Vec<_>>(),
                ))
            );
        }
        if case.language == "llvm" {
            for (label, count) in [
                ("llvm.file.module", 1),
                ("llvm.function.declaration", 1),
                ("llvm.external_function.declaration", 1),
                ("llvm.header.signature", 2),
                ("llvm.name.definition", 1),
                ("llvm.declared_name.definition", 1),
            ] {
                assert_eq!(
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| fact.syntax_kind().as_str() == label)
                        .count(),
                    count,
                    "BOM-bearing LLVM control {label}"
                );
            }
            let module = control_output
                .facts()
                .iter()
                .find(|fact| fact.syntax_kind().as_str() == "llvm.file.module")
                .unwrap();
            assert_eq!(
                (module.span().start_byte(), module.span().end_byte()),
                (0, u64::try_from(text.len()).unwrap())
            );
            assert!(
                control_output.facts().iter().all(|fact| !fact
                    .syntax_kind()
                    .as_str()
                    .contains("ssa")
                    && !fact.syntax_kind().as_str().ends_with(".reference"))
            );
        }
        if case.language == "slang" {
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
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    count,
                    "{syntax}"
                );
            }
        }
        if case.language == "svelte" {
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
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    count,
                    "{syntax}"
                );
            }
        }
        if case.language == "jsonnet" {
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
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == label)
                        .count(),
                    count,
                    "{label}"
                );
            }
        }
        if case.language == "starlark" {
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
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| fact.kind() == kind && fact.syntax_kind().as_str() == syntax)
                        .count(),
                    expected,
                    "BOM-bearing Starlark control {syntax}"
                );
            }
            let modules: Vec<_> = control_output
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Module
                        && fact.syntax_kind().as_str() == "starlark.file.module"
                })
                .collect();
            assert_eq!(modules.len(), 1);
            assert_eq!(
                (modules[0].span().start_byte(), modules[0].span().end_byte()),
                (0, u64::try_from(text.len()).unwrap())
            );
        }
        if case.language == "erb" {
            for (syntax, expected) in [
                ("erb.output_ruby_parsed.expression", 2),
                ("erb.statement_ruby_parsed.expression", 1),
            ] {
                assert_eq!(
                    control_output
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Signature
                                && fact.syntax_kind().as_str() == syntax
                                && fact.span().start_byte() < fact.span().end_byte()
                        })
                        .count(),
                    expected,
                    "erb positive native Ruby parse marker {syntax}"
                );
            }
        }
        // These native data facts are not typed IR certificates. DQL and the
        // line-based RDF codecs still require whole physical UTF-8 sources.
        let expressions: &[&str] = match case.language {
            "dql" => &[
                "dql.operation.expression",
                "dql.root.expression",
                "dql.predicate.expression",
            ],
            "ntriples" => &[
                "ntriples.statement.expression",
                "ntriples.subject.expression",
                "ntriples.predicate.expression",
                "ntriples.object.expression",
            ],
            "nquads" => &[
                "nquads.statement.expression",
                "nquads.subject.expression",
                "nquads.predicate.expression",
                "nquads.object.expression",
                "nquads.graph.expression",
            ],
            "nquads-dgraph" => &[
                "nquads-dgraph.statement.expression",
                "nquads-dgraph.subject.expression",
                "nquads-dgraph.predicate.expression",
                "nquads-dgraph.object.expression",
            ],
            _ => &[],
        };
        for syntax in expressions {
            assert!(
                control_output.facts().iter().any(|fact| {
                    fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == *syntax
                        && fact.span().start_byte() < fact.span().end_byte()
                }),
                "{} positive native data fact {syntax}",
                case.language
            );
        }
        assert_eq!(provider.stats().checked_out_parsers, 0);

        for encoding in ENCODINGS {
            let raw = encode(&text, encoding);
            let fixture = Fixture::new(case.name, &raw);
            let output = parse(
                &provider,
                &fixture,
                &budget,
                case.language,
                encoding.as_str(),
            );
            assert_raw_report(&output, &fixture, case.language);
            assert_no_encoding_or_limit_diagnostics(&output, case.language);
            assert_eq!(fixture.snapshot.content(), raw);
            assert_eq!(fixture.source.content_hash(), content_hash(&raw));
            assert_capture_equivalence(
                &control_output,
                &output,
                &fixture,
                &text,
                encoding,
                case.language,
            );
            assert_diagnostic_equivalence(&control_output, &output, &fixture, &text, case.language);
            assert_eq!(
                output.report().coverage().status(),
                control_output.report().coverage().status(),
                "{} {encoding:?}",
                case.language
            );
            assert_eq!(
                output.report().coverage().skipped_regions(),
                control_output.report().coverage().skipped_regions(),
                "{} {encoding:?}",
                case.language
            );
            assert_eq!(
                output.report().resources().syntax_nodes(),
                control_output.report().resources().syntax_nodes(),
                "{} {encoding:?}",
                case.language
            );
            assert_eq!(
                output.report().resources().max_syntax_depth(),
                control_output.report().resources().max_syntax_depth(),
                "{} {encoding:?}",
                case.language
            );
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Capture<'a> {
    local_id: u64,
    parent: Option<u64>,
    kind: SyntaxFactKind,
    depth: usize,
    syntax: &'a str,
    start: usize,
    end: usize,
}

fn assert_capture_equivalence(
    control: &ParseOutput,
    encoded: &ParseOutput,
    fixture: &Fixture,
    text: &str,
    encoding: SourceTextEncoding,
    language: &str,
) {
    assert!(
        !control.facts().is_empty(),
        "{language} fixture has structural captures"
    );
    let expected: Vec<_> = control
        .facts()
        .iter()
        .map(|fact| Capture {
            local_id: fact.local_id(),
            parent: fact.parent(),
            kind: fact.kind(),
            depth: fact.depth(),
            syntax: fact.syntax_kind().as_str(),
            start: physical_offset(text, fact.span().start_byte()),
            end: physical_offset(text, fact.span().end_byte()),
        })
        .collect();
    let actual: Vec<_> = encoded
        .facts()
        .iter()
        .map(|fact| Capture {
            local_id: fact.local_id(),
            parent: fact.parent(),
            kind: fact.kind(),
            depth: fact.depth(),
            syntax: fact.syntax_kind().as_str(),
            start: usize::try_from(fact.span().start_byte()).unwrap(),
            end: usize::try_from(fact.span().end_byte()).unwrap(),
        })
        .collect();
    assert_eq!(actual, expected, "{language} {encoding:?}");
    for (control_fact, encoded_fact) in control.facts().iter().zip(encoded.facts()) {
        let span = encoded_fact.span();
        assert_eq!(span.file(), fixture.snapshot.file());
        assert!(span.start_byte().is_multiple_of(2));
        assert!(span.end_byte().is_multiple_of(2));
        let raw = fixture
            .snapshot
            .content()
            .get(
                usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap(),
            )
            .unwrap();
        let decoded: String =
            char::decode_utf16(raw.as_chunks::<2>().0.iter().map(|unit| match encoding {
                SourceTextEncoding::Utf16Le => u16::from_le_bytes(*unit),
                SourceTextEncoding::Utf16Be => u16::from_be_bytes(*unit),
            }))
            .collect::<Result<_, _>>()
            .expect("capture endpoints never split a surrogate pair");
        let control_text = text
            .get(
                usize::try_from(control_fact.span().start_byte()).unwrap()
                    ..usize::try_from(control_fact.span().end_byte()).unwrap(),
            )
            .unwrap();
        assert_eq!(
            decoded, control_text,
            "{language} {encoding:?} exact capture text"
        );
    }
}

fn assert_diagnostic_equivalence(
    control: &ParseOutput,
    encoded: &ParseOutput,
    fixture: &Fixture,
    text: &str,
    language: &str,
) {
    assert_eq!(
        encoded.diagnostics().len(),
        control.diagnostics().len(),
        "{language}"
    );
    for (expected, actual) in control.diagnostics().iter().zip(encoded.diagnostics()) {
        assert_eq!(actual.code(), expected.code(), "{language}");
        assert_eq!(actual.severity(), expected.severity(), "{language}");
        assert_eq!(
            actual.coverage_effect(),
            expected.coverage_effect(),
            "{language}"
        );
        match (expected.source(), actual.source()) {
            (Some(expected), Some(actual)) => {
                assert_eq!(actual.repository(), fixture.source.repository());
                assert_eq!(actual.generation(), fixture.source.generation());
                assert_eq!(actual.content_hash(), fixture.snapshot.content_hash());
                assert_eq!(actual.span().file(), fixture.snapshot.file());
                assert_eq!(
                    usize::try_from(actual.span().start_byte()).unwrap(),
                    physical_offset(text, expected.span().start_byte()),
                    "{language}"
                );
                assert_eq!(
                    usize::try_from(actual.span().end_byte()).unwrap(),
                    physical_offset(text, expected.span().end_byte()),
                    "{language}"
                );
            }
            (None, None) => {}
            _ => panic!("{language} diagnostic source presence changed"),
        }
    }
}

fn assert_raw_report(output: &ParseOutput, fixture: &Fixture, language: &str) {
    let raw = fixture.snapshot.content();
    assert_eq!(fixture.source.content_hash(), content_hash(raw));
    assert_eq!(
        fixture.source.span().end_byte(),
        u64::try_from(raw.len()).unwrap()
    );
    assert_eq!(
        output.report().coverage().total_source_bytes(),
        raw.len(),
        "{language}"
    );
    assert_eq!(
        output.report().coverage().covered_source_bytes(),
        raw.len(),
        "{language} full traversal accounts original bytes without claiming complete semantics"
    );
    assert_eq!(
        output.report().resources().source_bytes(),
        raw.len(),
        "{language}"
    );
}

fn assert_no_encoding_or_limit_diagnostics(output: &ParseOutput, language: &str) {
    for diagnostic in output.diagnostics() {
        let code = diagnostic.code().as_str();
        assert!(
            !code.contains("encoding")
                && !code.contains("utf")
                && !code.contains("fallback")
                && !code.contains("limit"),
            "{language} neutral fixture unexpectedly reports {code}"
        );
    }
}

fn physical_offset(text: &str, projected: u64) -> usize {
    let projected = usize::try_from(projected).unwrap();
    text.get(..projected)
        .expect("UTF-8 control endpoint is an exact scalar boundary")
        .encode_utf16()
        .count()
        * 2
}

fn encode(text: &str, encoding: SourceTextEncoding) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| match encoding {
            SourceTextEncoding::Utf16Le => unit.to_le_bytes(),
            SourceTextEncoding::Utf16Be => unit.to_be_bytes(),
        })
        .collect()
}

fn parse(
    provider: &TreeSitterProvider,
    fixture: &Fixture,
    budget: &AnalysisLimits,
    language: &str,
    encoding: &str,
) -> ParseOutput {
    let source = GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap();
    assert_eq!(source.bytes(), fixture.snapshot.content());
    assert_eq!(
        source.source_ref().content_hash(),
        fixture.snapshot.content_hash()
    );
    let request = ParseRequest::new(
        source,
        LanguageId::new(language).unwrap(),
        EncodingId::new(encoding).unwrap(),
        Vec::new(),
        budget,
    )
    .unwrap();
    execute_parse(provider, &request, MEMORY_POLICY, &deadline())
        .unwrap_or_else(|error| panic!("{language} {encoding} native parse failed: {error}"))
}

fn provider() -> TreeSitterProvider {
    TreeSitterProvider::new(
        RuntimeConfig::new(
            MAX_SOURCE_BYTES,
            16_384,
            128,
            16,
            64,
            1,
            2 * MAX_SOURCE_BYTES,
            ParserSettings::new(128).unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn limits() -> AnalysisLimits {
    let batch = BatchThresholds::new(128, 256 * 1024, 8, 4096).unwrap();
    let stream =
        StreamLimits::new(64, 4096, 4 * 1024 * 1024, 64, 64 * 1024, 128 * 1024, batch).unwrap();
    AnalysisLimits::new(
        MAX_SOURCE_BYTES,
        16_384,
        128,
        16,
        8 * MAX_SOURCE_BYTES,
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
    fn new(name: &str, raw: &[u8]) -> Self {
        let temporary = tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let relative = RelativePath::parse(Path::new(name)).unwrap();
        fs::write(temporary.path().join(relative.as_str()), raw).unwrap();
        let repository_id = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".parse().unwrap();
        let repository = RepositoryRoot::open(repository_id, temporary.path()).unwrap();
        let snapshot = repository
            .snapshot(&relative, u64::try_from(MAX_SOURCE_BYTES).unwrap())
            .unwrap();
        let source = SourceRef::new(
            repository_id,
            "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
                .parse()
                .unwrap(),
            SourceSpan::new(snapshot.file(), 0, u64::try_from(raw.len()).unwrap()).unwrap(),
            snapshot.content_hash(),
            None,
        );
        Self {
            _temporary: temporary,
            snapshot,
            source,
        }
    }
}
