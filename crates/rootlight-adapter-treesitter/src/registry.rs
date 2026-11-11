//! Checked identities and capabilities for the audited grammar families.
//!
//! Runtime code resolves private Tree-sitter languages through this closed
//! registry; callers can inspect only stable, parser-independent descriptors.

use rootlight_adapter_sdk::{EncodingId, LanguageId};
use tree_sitter::Language;

const TREE_SITTER_MIN_ABI: usize = 13;
const TREE_SITTER_MAX_ABI: usize = 15;

/// A native grammar family audited for Rootlight's syntax fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum GrammarFamily {
    /// Native DQL query roles; schema targets and execution remain separate.
    Dql,
    /// Native N-Triples statements; RDF graph evaluation remains separate.
    NTriples,
    /// Native standard N-Quads roles; dataset evaluation remains separate.
    NQuads,
    /// Native Dgraph physical identifiers/default values without database UID resolution.
    NQuadsDgraph,
    /// SPARQL written requests without query evaluation or external resource loading.
    Sparql,
    /// Notation3 written source without logical inference or external IRI loading.
    N3,
    /// TriG written graph containers without inference or external IRI loading.
    Trig,
    /// Turtle written RDF declarations without inference or external IRI loading.
    Turtle,
    /// TypeSpec written declarations without imported type or decorator evaluation.
    TypeSpec,
    /// LLVM IR written function owners without SSA or executable evaluation.
    Llvm,
    /// RON written data structure without Rust binding or deserialization evaluation.
    Ron,
    /// WESL written shader functions and native-proven local parameters.
    Wesl,
    /// ERB host syntax; embedded Ruby and rendering are separately qualified.
    Erb,
    /// Nushell written declarations without shell or completion evaluation.
    Nushell,
    /// Idris written source; evaluation and dependent-type resolution are separate.
    Idris,
    /// GNU BRE static file-text syntax; written labels/branch bindings remain separate.
    Sed,
    /// Written Wolfram delayed heads, String patterns and finite Module reads.
    Wolfram,
    /// Pug native written syntax without template or embedded JavaScript evaluation.
    Pug,
    /// Liquid written loop items and scoped local value reads without evaluation.
    Liquid,
    /// Handlebars written block parameters without helper or property evaluation.
    Handlebars,
    /// Lean written direct definitions and explicit typed formals.
    Lean,
    /// Dockerfile written stages and clean literal prior-stage references.
    Dockerfile,
    /// Chapel written modules, ordinary procedure overloads and formal headers.
    Chapel,
    /// GDScript written file class owners and direct callable declarations.
    Gdscript,
    /// Meson physical source; project evaluation and dynamic names remain separate.
    Meson,
    /// CoffeeScript written owners; runtime targets and inferred types remain unknown.
    Coffeescript,
    /// Q# written headers and finite native same-owner argument reads.
    Qsharp,
    /// Standard ML written function heads without inferred pattern bindings.
    StandardMl,
    /// WebAssembly text named modules, functions and scalar parameters.
    Wat,
    /// Mojo written declarations without compiler or runtime inference.
    Mojo,
    /// Hare written declarations and native-certified same-file ordinary calls.
    Hare,
    /// Haxe written class members and native-proven local argument reads.
    Haxe,
    /// Ring written single-class methods and certified ordinary formal Reads.
    Ring,
    /// QML written object members and native-proven id calls.
    Qml,
    /// Modelica written functions and inputs, without equation or runtime evaluation.
    Modelica,
    /// D written headers without template evaluation or compiler binding.
    D,
    /// HCL bare written properties without evaluation or provider binding.
    Hcl,
    /// Ada written owners with bounded direct nested procedure calls.
    Ada,
    /// Zig written binders without import or comptime evaluation.
    Zig,
    /// Crystal written declarations without type inference or macro expansion.
    Crystal,
    /// CUE static labels without constraint or import evaluation.
    Cue,
    /// Pony written owners and direct members without runtime dispatch.
    Pony,
    /// Fish written functions without command execution or expansion.
    Fish,
    /// Nim written declarations without compile-time evaluation or type inference.
    Nim,
    /// Clojure and ClojureScript written namespaces and lexical functions.
    Clojure,
    /// Racket written bindings without custom-reader execution.
    Racket,
    /// GraphQL physical SDL and executable documents without schema execution.
    Graphql,
    /// Elixir written modules and functions without macro expansion or BEAM binding.
    Elixir,
    /// Written Protocol Buffers schemas without descriptor or wire validation.
    Protobuf,
    /// Written Thrift IDL without codegen or wire validation.
    Thrift,
    /// Cap'n Proto schema owners without compiler or wire-format evaluation.
    Capnp,
    /// Rust grammar.
    Rust,
    /// Python grammar.
    Python,
    /// GYP literal build descriptions over the authenticated Python native AST.
    Gyp,
    /// Native ABAP declarations and same-file implementation locations with binding gaps.
    Abap,
    /// Native ActionScript declarations without compiler or runtime binding inference.
    ActionScript,
    /// Native Hack declarations without import, type or runtime binding inference.
    Hack,
    /// Generic Starlark written declarations and lexical references without host evaluation.
    Starlark,
    /// Written Jsonnet binders and ordered lexical reads without evaluation.
    Jsonnet,
    /// Written Svelte markup; embedded bodies use separately reviewed native routes.
    Svelte,
    /// Slang written outlines with an explicitly certified native dialect backend.
    Slang,
    /// Native kdb q named lambdas and explicit formals without runtime evaluation.
    Q,
    /// Native VB.NET written owners, ordinary methods and formal declarations.
    VbNet,
    /// Native Vento host declarations without embedded JavaScript evaluation.
    Vento,
    /// JavaScript and JSX grammar with typed-syntax tolerance.
    JavaScript,
    /// Java grammar.
    Java,
    /// Apex written source without Salesforce compiler or runtime inference.
    Apex,
    /// Go grammar.
    Go,
    /// TypeScript grammar.
    TypeScript,
    /// C grammar.
    C,
    /// C++ grammar.
    Cpp,
    /// CUDA written source and the native parser for explicit C++ .cuh headers.
    Cuda,
    /// C# grammar.
    CSharp,
    /// Kotlin grammar.
    Kotlin,
    /// PHP grammar with mixed HTML support.
    Php,
    /// Lua grammar.
    Lua,
    /// Ruby grammar.
    Ruby,
    /// Swift grammar with checked scanner state restoration.
    Swift,
    /// CSS grammar with CSS-defined Unicode and whitespace boundaries.
    Css,
    /// Bash grammar with checked scanner restoration and ordered heredoc inputs.
    Bash,
    /// JSON grammar with source-bound object members and array elements.
    Json,
    /// JSON with comments and trailing commas, preserving physical source offsets.
    Jsonc,
    /// Explicit Draft 2020-12 schema contexts over the checked JSON grammar.
    JsonSchema,
    /// TOML grammar with source-bound keys, tables and array occurrences.
    Toml,
    /// YAML grammar with document-local data and serialization identities.
    Yaml,
    /// HTML source grammar; does not construct a browser DOM.
    Html,
    /// SQL source declarations; does not execute migrations or infer a live catalog.
    Sql,
    /// R source assignments and closures; runtime environments are not evaluated.
    R,
    /// Solidity source declarations; EVM execution and dynamic dispatch are not evaluated.
    Solidity,
    /// Scala source declarations; implicit search and JVM dispatch are not evaluated.
    Scala,
    /// Dart written declarations; package and dynamic dispatch resolution remain separate.
    Dart,
    /// PowerShell written declarations; runtime command resolution remains separate.
    PowerShell,
    /// Markdown block grammar; inline and embedded interpretation is a separate stage.
    Markdown,
    /// Astro source host with distinct server, client and template regions.
    Astro,
    /// Objective-C source syntax; Objective-C++ requires a separate grammar.
    ObjectiveC,
    /// Nix expressions and authored bindings without runtime evaluation.
    Nix,
    /// MATLAB written source syntax; runtime workspace and dispatch remain separate.
    Matlab,
    /// Perl written declarations; package and runtime dispatch resolution remain separate.
    Perl,
    /// Groovy written declarations; runtime metaprogramming and dispatch remain separate.
    Groovy,
    /// Visual Basic for Applications source syntax, without Office runtime evaluation.
    Vba,
    /// Shared classic Visual Basic syntax without a proven VBA or VB6 dialect.
    VisualBasicClassic,
    /// Haskell written declarations; type checking and class dispatch remain separate.
    Haskell,
    /// F# implementation syntax without type checking or conditional-branch evaluation.
    FSharp,
    /// F# signature syntax without implementation or signature-conformance inference.
    FSharpSignature,
    /// Explicit fixed-column COBOL syntax without compiler or dispatch inference.
    CobolFixed,
    /// Explicit free-format COBOL syntax without fixed-column filtering.
    CobolFree,
    /// Free-form Fortran physical source without compiler or template expansion.
    Fortran,
    /// Oracle PL/SQL written source without compiler or catalog evaluation.
    PlSql,
    /// SAS physical source without macro expansion or runtime execution.
    Sas,
    /// Pascal written source without compiler, preprocessor or binding inference.
    Pascal,
    /// Common Lisp written forms without reader, macro or runtime binding inference.
    CommonLisp,
    /// Scheme written owners without macro expansion or runtime binding inference.
    Scheme,
    /// OCaml written implementation syntax without type or module inference.
    Ocaml,
    /// OCaml written interfaces without implementation or conformance inference.
    OcamlInterface,
    /// Assembly written owners without expansion, ISA validation or assembled binding.
    Assembly,
    /// GLSL written source without shader linking or preprocessor selection.
    Glsl,
    /// HLSL written source without register evaluation, profile or linked bindings.
    Hlsl,
    /// WGSL written shader syntax without type, resource or pipeline binding inference.
    Wgsl,
    /// Written XML source; no DOM, namespace or validity inference.
    Xml,
    /// Written DTD source; no entity expansion or declaration-kind substitution.
    Dtd,
    /// Written CMake declarations and command sites without configuration evaluation.
    CMake,
    /// Written Julia source without type inference, macro expansion or multiple dispatch.
    Julia,
    /// Written Eiffel source without inheritance or dispatch target inference.
    Eiffel,
    /// Written Coq syntax without proof checking or elaborated binding inference.
    Coq,
    /// Written Verilog source before preprocessing and elaboration.
    Verilog,
    /// Physical VHDL declarations before library binding or elaboration.
    Vhdl,
    /// Written SystemVerilog source before preprocessing and elaboration.
    SystemVerilog,
    /// Written V source without compiler, foreign or receiver binding inference.
    V,
}

impl GrammarFamily {
    pub(crate) const fn is_json(self) -> bool {
        matches!(self, Self::Json | Self::Jsonc)
    }

    pub(crate) const fn is_classic_basic(self) -> bool {
        matches!(self, Self::Vba | Self::VisualBasicClassic)
    }

    pub(crate) const fn is_cobol(self) -> bool {
        matches!(self, Self::CobolFixed | Self::CobolFree)
    }
}

/// Stable parser-independent metadata for one registered grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrammarDescriptor {
    family: GrammarFamily,
    language: LanguageId,
    grammar_version: &'static str,
    grammar_source_sha256: &'static str,
    parser_sha256: &'static str,
    scanner_sha256: Option<&'static str>,
    abi_version: usize,
    encoding: EncodingId,
}

impl GrammarDescriptor {
    /// Returns the grammar family.
    #[must_use]
    pub const fn family(&self) -> GrammarFamily {
        self.family
    }

    /// Returns the normalized language identity.
    #[must_use]
    pub const fn language(&self) -> &LanguageId {
        &self.language
    }

    /// Returns the exact grammar crate version.
    #[must_use]
    pub const fn grammar_version(&self) -> &'static str {
        self.grammar_version
    }

    /// Returns the exact source identity enforced by the grammar lock.
    ///
    /// Published grammars retain their crates.io archive checksum. An unpublished
    /// local binding uses the canonical vendored file-manifest SHA-256 instead.
    #[must_use]
    pub const fn grammar_source_sha256(&self) -> &'static str {
        self.grammar_source_sha256
    }

    /// Returns the enforced generated `parser.c` SHA-256.
    #[must_use]
    pub const fn parser_sha256(&self) -> &'static str {
        self.parser_sha256
    }

    /// Returns the enforced generated scanner SHA-256 when one is linked.
    #[must_use]
    pub const fn scanner_sha256(&self) -> Option<&'static str> {
        self.scanner_sha256
    }

    /// Returns the generated parser ABI.
    #[must_use]
    pub const fn abi_version(&self) -> usize {
        self.abi_version
    }

    /// Returns the only admitted source encoding.
    #[must_use]
    pub const fn encoding(&self) -> &EncodingId {
        &self.encoding
    }
}

/// Closed registry of audited linked grammars and their analysis identities.
#[derive(Debug, Clone)]
pub struct GrammarRegistry {
    descriptors: Vec<GrammarDescriptor>,
}

impl GrammarRegistry {
    /// Builds the complete audited registry and verifies every native ABI.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if an SDK label is invalid or a linked grammar
    /// falls outside Tree-sitter's supported ABI interval.
    pub fn audited() -> Result<Self, RegistryError> {
        let mut descriptors = Vec::with_capacity(120);
        for family in [
            GrammarFamily::Dql,
            GrammarFamily::NTriples,
            GrammarFamily::NQuads,
            GrammarFamily::NQuadsDgraph,
            GrammarFamily::Sparql,
            GrammarFamily::N3,
            GrammarFamily::Trig,
            GrammarFamily::Turtle,
            GrammarFamily::TypeSpec,
            GrammarFamily::Llvm,
            GrammarFamily::Ron,
            GrammarFamily::Wesl,
            GrammarFamily::Erb,
            GrammarFamily::Nushell,
            GrammarFamily::Idris,
            GrammarFamily::Sed,
            GrammarFamily::Wolfram,
            GrammarFamily::Pug,
            GrammarFamily::Liquid,
            GrammarFamily::Handlebars,
            GrammarFamily::Lean,
            GrammarFamily::Dockerfile,
            GrammarFamily::Coffeescript,
            GrammarFamily::Meson,
            GrammarFamily::Gdscript,
            GrammarFamily::Qsharp,
            GrammarFamily::Chapel,
            GrammarFamily::StandardMl,
            GrammarFamily::Wat,
            GrammarFamily::Mojo,
            GrammarFamily::Haxe,
            GrammarFamily::Qml,
            GrammarFamily::Modelica,
            GrammarFamily::Ring,
            GrammarFamily::Hare,
            GrammarFamily::D,
            GrammarFamily::Hcl,
            GrammarFamily::Ada,
            GrammarFamily::Zig,
            GrammarFamily::Crystal,
            GrammarFamily::Cue,
            GrammarFamily::Pony,
            GrammarFamily::Fish,
            GrammarFamily::Nim,
            GrammarFamily::Clojure,
            GrammarFamily::Racket,
            GrammarFamily::Graphql,
            GrammarFamily::Elixir,
            GrammarFamily::Protobuf,
            GrammarFamily::Thrift,
            GrammarFamily::Capnp,
            GrammarFamily::Rust,
            GrammarFamily::Python,
            GrammarFamily::Gyp,
            GrammarFamily::Abap,
            GrammarFamily::ActionScript,
            GrammarFamily::Hack,
            GrammarFamily::Starlark,
            GrammarFamily::Jsonnet,
            GrammarFamily::Svelte,
            GrammarFamily::Slang,
            GrammarFamily::Q,
            GrammarFamily::VbNet,
            GrammarFamily::Vento,
            GrammarFamily::JavaScript,
            GrammarFamily::Java,
            GrammarFamily::Apex,
            GrammarFamily::Go,
            GrammarFamily::TypeScript,
            GrammarFamily::C,
            GrammarFamily::Cpp,
            GrammarFamily::Cuda,
            GrammarFamily::CSharp,
            GrammarFamily::Kotlin,
            GrammarFamily::Php,
            GrammarFamily::Lua,
            GrammarFamily::Ruby,
            GrammarFamily::Swift,
            GrammarFamily::Css,
            GrammarFamily::Bash,
            GrammarFamily::Json,
            GrammarFamily::Jsonc,
            GrammarFamily::JsonSchema,
            GrammarFamily::Toml,
            GrammarFamily::Yaml,
            GrammarFamily::Html,
            GrammarFamily::Sql,
            GrammarFamily::R,
            GrammarFamily::Solidity,
            GrammarFamily::Scala,
            GrammarFamily::Dart,
            GrammarFamily::PowerShell,
            GrammarFamily::Markdown,
            GrammarFamily::Astro,
            GrammarFamily::ObjectiveC,
            GrammarFamily::Nix,
            GrammarFamily::Matlab,
            GrammarFamily::Perl,
            GrammarFamily::Groovy,
            GrammarFamily::Vba,
            GrammarFamily::VisualBasicClassic,
            GrammarFamily::Haskell,
            GrammarFamily::FSharp,
            GrammarFamily::FSharpSignature,
            GrammarFamily::CobolFixed,
            GrammarFamily::CobolFree,
            GrammarFamily::Fortran,
            GrammarFamily::PlSql,
            GrammarFamily::Sas,
            GrammarFamily::Pascal,
            GrammarFamily::CommonLisp,
            GrammarFamily::Assembly,
            GrammarFamily::Scheme,
            GrammarFamily::Ocaml,
            GrammarFamily::OcamlInterface,
            GrammarFamily::Glsl,
            GrammarFamily::Hlsl,
            GrammarFamily::Wgsl,
            GrammarFamily::Xml,
            GrammarFamily::Dtd,
            GrammarFamily::CMake,
            GrammarFamily::Julia,
            GrammarFamily::Eiffel,
            GrammarFamily::Coq,
            GrammarFamily::Vhdl,
            GrammarFamily::Verilog,
            GrammarFamily::SystemVerilog,
            GrammarFamily::V,
        ] {
            let language = language_for(family);
            let abi_version = language.abi_version();
            if !(TREE_SITTER_MIN_ABI..=TREE_SITTER_MAX_ABI).contains(&abi_version) {
                return Err(RegistryError::UnsupportedAbi {
                    family,
                    observed: abi_version,
                    minimum: TREE_SITTER_MIN_ABI,
                    maximum: TREE_SITTER_MAX_ABI,
                });
            }
            let identity = identity_for(family);
            descriptors.push(GrammarDescriptor {
                family,
                language: LanguageId::new(identity.language_id)
                    .map_err(|_| RegistryError::InvalidBuiltInIdentity { family })?,
                grammar_version: identity.grammar_version,
                grammar_source_sha256: identity.source_package_sha256,
                parser_sha256: identity.parser_sha256,
                scanner_sha256: identity.scanner_sha256,
                abi_version,
                encoding: EncodingId::new("utf-8")
                    .map_err(|_| RegistryError::InvalidBuiltInIdentity { family })?,
            });
        }
        descriptors.sort_by_key(|descriptor| descriptor.family);
        Ok(Self { descriptors })
    }

    /// Returns descriptors in stable family order.
    #[must_use]
    pub fn descriptors(&self) -> &[GrammarDescriptor] {
        &self.descriptors
    }

    /// Finds one registered family.
    #[must_use]
    pub fn get(&self, family: GrammarFamily) -> Option<&GrammarDescriptor> {
        self.descriptors
            .binary_search_by_key(&family, |descriptor| descriptor.family)
            .ok()
            .and_then(|index| self.descriptors.get(index))
    }

    pub(crate) fn family_for_language(&self, language: &LanguageId) -> Option<GrammarFamily> {
        self.descriptors
            .iter()
            .find(|descriptor| descriptor.language == *language)
            .map(|descriptor| descriptor.family)
    }
}

/// Failure to initialize the audited grammar registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// A hard-coded SDK identity violated its own grammar.
    #[error("built-in grammar identity is invalid for {family:?}")]
    InvalidBuiltInIdentity {
        /// Affected grammar.
        family: GrammarFamily,
    },
    /// A generated grammar uses an unsupported Tree-sitter ABI.
    #[error(
        "{family:?} grammar ABI {observed} is outside supported interval {minimum}..={maximum}"
    )]
    UnsupportedAbi {
        /// Affected grammar.
        family: GrammarFamily,
        /// Linked grammar ABI.
        observed: usize,
        /// Minimum runtime ABI.
        minimum: usize,
        /// Maximum runtime ABI.
        maximum: usize,
    },
}

pub(crate) fn native_family_for_source(family: GrammarFamily, path: &str) -> GrammarFamily {
    if family == GrammarFamily::Cpp
        && path
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("cuh"))
    {
        return GrammarFamily::Cuda;
    }
    if family == GrammarFamily::TypeScript
        && path
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("tsx"))
    {
        // The JavaScript family already audits the TSX native parser. Sharing its
        // tree identity is safe; extraction still uses TypeScript's query contract.
        GrammarFamily::JavaScript
    } else {
        family
    }
}

pub(crate) fn language_for(family: GrammarFamily) -> Language {
    match family {
        GrammarFamily::Dql => rootlight_tree_sitter_dql::LANGUAGE.into(),
        GrammarFamily::NTriples => rootlight_tree_sitter_ntriples::LANGUAGE.into(),
        GrammarFamily::NQuads => rootlight_tree_sitter_nquads::LANGUAGE.into(),
        GrammarFamily::NQuadsDgraph => rootlight_tree_sitter_nquads_dgraph::LANGUAGE.into(),
        GrammarFamily::Sparql => tree_sitter_sparql::LANGUAGE.into(),
        GrammarFamily::N3 => tree_sitter_n3::LANGUAGE.into(),
        GrammarFamily::Trig | GrammarFamily::Turtle => tree_sitter_turtle::LANGUAGE.into(),
        GrammarFamily::TypeSpec => tree_sitter_typespec::LANGUAGE.into(),
        GrammarFamily::Llvm => tree_sitter_llvm::LANGUAGE.into(),
        GrammarFamily::Ron => tree_sitter_ron::LANGUAGE.into(),
        GrammarFamily::Wesl => tree_sitter_wesl::LANGUAGE.into(),
        GrammarFamily::Erb => tree_sitter_embedded_template::LANGUAGE.into(),
        GrammarFamily::Nushell => tree_sitter_nu::LANGUAGE.into(),
        GrammarFamily::Hcl => tree_sitter_hcl::LANGUAGE.into(),
        GrammarFamily::Ada => tree_sitter_ada::LANGUAGE.into(),
        GrammarFamily::Haxe => tree_sitter_haxe::LANGUAGE.into(),
        GrammarFamily::Qml => tree_sitter_qmljs::LANGUAGE.into(),
        GrammarFamily::Ring => tree_sitter_ring::LANGUAGE.into(),
        GrammarFamily::Gdscript => tree_sitter_gdscript::LANGUAGE.into(),
        GrammarFamily::Idris => tree_sitter_idris::LANGUAGE.into(),
        GrammarFamily::Sed => tree_sitter_gsed::LANGUAGE_BRE.into(),
        GrammarFamily::Wolfram => tree_sitter_wolfram::LANGUAGE.into(),
        GrammarFamily::Pug => tree_sitter_pug::LANGUAGE.into(),
        GrammarFamily::Liquid => tree_sitter_liquid::LANGUAGE.into(),
        GrammarFamily::Handlebars => tree_sitter_glimmer::LANGUAGE.into(),
        GrammarFamily::Lean => tree_sitter_lean::LANGUAGE.into(),
        GrammarFamily::Coffeescript => tree_sitter_coffeescript::LANGUAGE.into(),
        GrammarFamily::Meson => tree_sitter_meson::LANGUAGE.into(),
        GrammarFamily::Dockerfile => tree_sitter_dockerfile::LANGUAGE.into(),
        GrammarFamily::Qsharp => tree_sitter_qsharp::LANGUAGE.into(),
        GrammarFamily::Chapel => tree_sitter_chapel::LANGUAGE.into(),
        GrammarFamily::StandardMl => tree_sitter_sml::LANGUAGE.into(),
        GrammarFamily::Wat => tree_sitter_wat::LANGUAGE.into(),
        GrammarFamily::Mojo => tree_sitter_mojo::LANGUAGE.into(),
        GrammarFamily::Hare => tree_sitter_hare::LANGUAGE.into(),
        GrammarFamily::Modelica => tree_sitter_modelica::LANGUAGE.into(),
        GrammarFamily::D => tree_sitter_d::LANGUAGE.into(),
        GrammarFamily::Zig => tree_sitter_zig::LANGUAGE.into(),
        GrammarFamily::Crystal => tree_sitter_crystal::LANGUAGE.into(),
        GrammarFamily::Cue => tree_sitter_cue::LANGUAGE.into(),
        GrammarFamily::Pony => tree_sitter_pony::LANGUAGE.into(),
        GrammarFamily::Fish => tree_sitter_fish::LANGUAGE.into(),
        GrammarFamily::Nim => tree_sitter_nim::LANGUAGE.into(),
        GrammarFamily::Clojure => tree_sitter_clojure::LANGUAGE.into(),
        GrammarFamily::Racket => tree_sitter_racket::LANGUAGE.into(),
        GrammarFamily::Graphql => tree_sitter_graphql::LANGUAGE_GRAPHQL.into(),
        GrammarFamily::Elixir => tree_sitter_elixir::LANGUAGE.into(),
        GrammarFamily::Protobuf => tree_sitter_proto::LANGUAGE.into(),
        GrammarFamily::Thrift => tree_sitter_thrift::LANGUAGE.into(),
        GrammarFamily::Capnp => tree_sitter_capnp::LANGUAGE.into(),
        GrammarFamily::Rust => tree_sitter_rust::LANGUAGE.into(),
        GrammarFamily::Python | GrammarFamily::Gyp => tree_sitter_python::LANGUAGE.into(),
        GrammarFamily::Abap => tree_sitter_abap::LANGUAGE.into(),
        GrammarFamily::ActionScript => tree_sitter_actionscript::LANGUAGE.into(),
        GrammarFamily::Hack => tree_sitter_hack::LANGUAGE.into(),
        GrammarFamily::Starlark => tree_sitter_starlark::LANGUAGE.into(),
        GrammarFamily::Jsonnet => tree_sitter_jsonnet::LANGUAGE.into(),
        GrammarFamily::Svelte => tree_sitter_svelte_ng::LANGUAGE.into(),
        GrammarFamily::Slang => tree_sitter_slang::LANGUAGE_SLANG.into(),
        GrammarFamily::Q => tree_sitter_q::LANGUAGE.into(),
        GrammarFamily::VbNet => tree_sitter_vbnet::LANGUAGE.into(),
        GrammarFamily::Vento => tree_sitter_vento::LANGUAGE.into(),
        // TSX accepts ordinary JavaScript and JSX while retaining declarations
        // around type annotations that otherwise trigger file-wide recovery.
        GrammarFamily::JavaScript => tree_sitter_typescript::LANGUAGE_TSX.into(),
        GrammarFamily::Java => tree_sitter_java::LANGUAGE.into(),
        GrammarFamily::Apex => tree_sitter_sfapex::apex::LANGUAGE.into(),
        GrammarFamily::Go => tree_sitter_go::LANGUAGE.into(),
        GrammarFamily::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        GrammarFamily::C => tree_sitter_c::LANGUAGE.into(),
        GrammarFamily::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        GrammarFamily::Cuda => tree_sitter_cuda::LANGUAGE.into(),
        GrammarFamily::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        GrammarFamily::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
        GrammarFamily::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        GrammarFamily::Lua => tree_sitter_lua::LANGUAGE.into(),
        GrammarFamily::Ruby => tree_sitter_ruby::LANGUAGE.into(),
        GrammarFamily::Swift => tree_sitter_swift::LANGUAGE.into(),
        GrammarFamily::Css => tree_sitter_css::LANGUAGE.into(),
        GrammarFamily::Bash => tree_sitter_bash::LANGUAGE.into(),
        GrammarFamily::Json | GrammarFamily::Jsonc | GrammarFamily::JsonSchema => {
            tree_sitter_json::LANGUAGE.into()
        }
        GrammarFamily::Toml => tree_sitter_toml_ng::LANGUAGE.into(),
        GrammarFamily::Yaml => tree_sitter_yaml::LANGUAGE.into(),
        GrammarFamily::Html => tree_sitter_html::LANGUAGE.into(),
        GrammarFamily::Sql => tree_sitter_sequel::LANGUAGE.into(),
        GrammarFamily::R => tree_sitter_r::LANGUAGE.into(),
        GrammarFamily::Solidity => tree_sitter_solidity::LANGUAGE.into(),
        GrammarFamily::Scala => tree_sitter_scala::LANGUAGE.into(),
        GrammarFamily::Dart => tree_sitter_dart::LANGUAGE.into(),
        GrammarFamily::PowerShell => tree_sitter_powershell::LANGUAGE.into(),
        GrammarFamily::Markdown => tree_sitter_md::LANGUAGE.into(),
        GrammarFamily::Astro => tree_sitter_astro_next::LANGUAGE.into(),
        GrammarFamily::ObjectiveC => tree_sitter_objc::LANGUAGE.into(),
        GrammarFamily::Nix => tree_sitter_nix::LANGUAGE.into(),
        GrammarFamily::Matlab => tree_sitter_matlab::LANGUAGE.into(),
        GrammarFamily::Perl => ts_parser_perl::LANGUAGE.into(),
        GrammarFamily::Groovy => dekobon_tree_sitter_groovy::LANGUAGE.into(),
        GrammarFamily::Vba | GrammarFamily::VisualBasicClassic => tree_sitter_vba::LANGUAGE.into(),
        GrammarFamily::Haskell => tree_sitter_haskell::LANGUAGE.into(),
        GrammarFamily::FSharp => tree_sitter_fsharp::LANGUAGE_FSHARP.into(),
        GrammarFamily::FSharpSignature => tree_sitter_fsharp::LANGUAGE_SIGNATURE.into(),
        GrammarFamily::CobolFixed => tree_sitter_cobol::FIXED.into(),
        GrammarFamily::CobolFree => tree_sitter_cobol::FREE.into(),
        GrammarFamily::Fortran => tree_sitter_fortran::LANGUAGE.into(),
        GrammarFamily::PlSql => tree_sitter_plsql::LANGUAGE.into(),
        GrammarFamily::Sas => tree_sitter_sas::LANGUAGE.into(),
        GrammarFamily::Pascal => tree_sitter_pascal::LANGUAGE.into(),
        GrammarFamily::CommonLisp => tree_sitter_commonlisp::LANGUAGE_COMMONLISP.into(),
        GrammarFamily::Scheme => tree_sitter_scheme::LANGUAGE_SCHEME.into(),
        GrammarFamily::Ocaml => tree_sitter_ocaml::LANGUAGE_OCAML.into(),
        GrammarFamily::OcamlInterface => tree_sitter_ocaml::LANGUAGE_OCAML_INTERFACE.into(),
        GrammarFamily::Assembly => tree_sitter_asm::LANGUAGE_ASSEMBLY.into(),
        GrammarFamily::Glsl => tree_sitter_glsl::LANGUAGE_GLSL.into(),
        GrammarFamily::Hlsl => tree_sitter_hlsl::LANGUAGE_HLSL.into(),
        GrammarFamily::Wgsl => tree_sitter_wgsl::LANGUAGE_WGSL.into(),
        GrammarFamily::Xml => tree_sitter_xml::LANGUAGE_XML.into(),
        GrammarFamily::Dtd => tree_sitter_xml::LANGUAGE_DTD.into(),
        GrammarFamily::CMake => tree_sitter_cmake::LANGUAGE_CMAKE.into(),
        GrammarFamily::Julia => tree_sitter_julia::LANGUAGE_JULIA.into(),
        GrammarFamily::Eiffel => tree_sitter_eiffel::LANGUAGE_EIFFEL.into(),
        GrammarFamily::Coq => tree_sitter_rocq::LANGUAGE.into(),
        GrammarFamily::V => tree_sitter_v::LANGUAGE_V.into(),
        GrammarFamily::Vhdl => tree_sitter_vhdl::LANGUAGE.into(),
        GrammarFamily::Verilog | GrammarFamily::SystemVerilog => {
            tree_sitter_systemverilog::LANGUAGE_SYSTEMVERILOG.into()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct GrammarIdentity {
    language_id: &'static str,
    grammar_version: &'static str,
    source_package_sha256: &'static str,
    parser_sha256: &'static str,
    scanner_sha256: Option<&'static str>,
}

const fn identity_for(family: GrammarFamily) -> GrammarIdentity {
    match family {
        GrammarFamily::Hcl => GrammarIdentity {
            language_id: "hcl",
            grammar_version: "1.2.0",
            source_package_sha256: "a990425a19545a653a8935bc36c53bc6027319a379c06538ec42533c2e286b09",
            parser_sha256: "09ebb173def18078ed193fc933052f5942b39859eea27ff9301f721e96c7803a",
            scanner_sha256: Some(
                "54738235a9d4b0052d35bdb30691906040265bafc751377ba9393749ee8d6bf1",
            ),
        },
        GrammarFamily::Ada => GrammarIdentity {
            language_id: "ada",
            grammar_version: "0.9.1",
            source_package_sha256: "16926552494876001b7cfca6f7147d3d253d4f328840ee9a7ac512fdea137ae9",
            parser_sha256: "d268db88890c106464ae933cfa8465c02439411b95d111a030732395044ef3a3",
            scanner_sha256: None,
        },
        GrammarFamily::Haxe => GrammarIdentity {
            language_id: "haxe",
            grammar_version: "0.13.0",
            source_package_sha256: "d294a758649b01dab6007beacdf0788310461427c0fc0cb580cc491776237bc1",
            parser_sha256: "a64fdefc7de96de0d23ab45ee3fd4f90b61db13909abb9c5b466a4f27e772852",
            scanner_sha256: Some(
                "2eee9efa0cfbcd6cf8c69e638a059ddf3f1abf47540a1e9460f1b9c805374277",
            ),
        },
        GrammarFamily::Qml => GrammarIdentity {
            language_id: "qml",
            grammar_version: "0.3.1",
            source_package_sha256: "1a8c3a2c14859d4a4ff4ba18a461dabd63741d65eab3945209c22bff67a658e4",
            parser_sha256: "da82f082ad20cba807cd4fd543bb66de82f0203b4a249c1da763e0f22defaaa5",
            scanner_sha256: Some(
                "bfb77d967596144bd1b69b8c418b671ed0885d4fb78ca648c4feb93ff80ef558",
            ),
        },
        GrammarFamily::Dockerfile => GrammarIdentity {
            language_id: "dockerfile",
            grammar_version: "0.2.0",
            source_package_sha256: "81e6c2333328b268c9ef7406cda0fee6808268c0907144a223932d5c33c773ed",
            parser_sha256: "95a06be957b58f1121ddf523cc8361d8a8c9f256ce0953c62c67bebbe1727612",
            scanner_sha256: Some(
                "76f04e79df9e21d82fbb0b98460dbe549db44ffbcf10373827e3175255d70595",
            ),
        },
        GrammarFamily::Idris => GrammarIdentity {
            language_id: "idris",
            grammar_version: "0.0.1",
            source_package_sha256: "ce59fa39fa7752a2fefb3a05c2e476903e6742e86c66af6b1660d58d3b055d45",
            parser_sha256: "f7b1b33a679d91a69187c2847d691e7b168a1d4349e9d0fc546a2d1c64dc3a10",
            scanner_sha256: Some(
                "b10b7218839b510dd7ef427ae2802bb500177b82731c14156e8bef135c6b0f8d",
            ),
        },
        GrammarFamily::Sed => GrammarIdentity {
            language_id: "sed",
            grammar_version: "0.4.0",
            source_package_sha256: "3b0834a5358ff23ea1273a178942f6286c2cc1e6c5919b0b49f1fe7837651b2f",
            parser_sha256: "f580c8ee7ae31e7ef805fa16ac6f9fc574ccac5ed8b9db56e8249491b3713377",
            scanner_sha256: Some(
                "fe32615ad4d49c6491e3232d2fa7a338c299eba8787fc3c8d9190cf2a116bd35",
            ),
        },
        GrammarFamily::Wolfram => GrammarIdentity {
            language_id: "wolfram",
            grammar_version: "0.0.1",
            source_package_sha256: "f0e5044cbd4c5273901c8c3ec7c16bf4397faf99d2157157f4636603722ae2c0",
            parser_sha256: "da8f47dd9dc2863e60148aea5e80d6965dc773d190c19cae723a92826c097cb0",
            scanner_sha256: Some(
                "478c2dbc815305e331d3b39ac29dcf787ffcff90cc68869742ac8cdfff30b75e",
            ),
        },
        GrammarFamily::Lean => GrammarIdentity {
            language_id: "lean",
            grammar_version: "0.2.0",
            source_package_sha256: "299ae7ac23237967277f048215d38b03e214278b042192563e1988ad0ebaa66b",
            parser_sha256: "b098bfe029a7db00d24909f6222324873294e77e5ee1c35da2c7326a105b7268",
            scanner_sha256: Some(
                "0357585e49a558e1c390441919e11ba3170e78d4622cdefba10b881168bc5c70",
            ),
        },
        GrammarFamily::NTriples => GrammarIdentity {
            language_id: "ntriples",
            grammar_version: "0.1.0",
            source_package_sha256: "58f0eb18638475ef695648c7450345b79124fb082bdb10dd9d797a03a36d80b6",
            parser_sha256: "e0e1564bd634125332170c9f4dde1d186f7becfe4ac458baa23429e08e7e5981",
            scanner_sha256: Some(
                "e2a23b0c6e64929cf5243eb2846f64f30a6f0c3f5458061c08fdcf5324fc9789",
            ),
        },
        GrammarFamily::NQuads => GrammarIdentity {
            language_id: "nquads",
            grammar_version: "0.1.0",
            source_package_sha256: "8199a8155100ca98dca441fe173bd56c3e2c382bea1d6ce92f3731496a22ac17",
            parser_sha256: "ac05831209cb07be7cf3e21c349f3a585b5502cc978de4c0458fb2cbde37da87",
            scanner_sha256: Some(
                "c19fbdb075f255928cb105291e1fe1ad9bee896bd2c0d0d9c634ab7914a349cb",
            ),
        },
        GrammarFamily::Dql => GrammarIdentity {
            language_id: "dql",
            grammar_version: "0.1.0",
            source_package_sha256: "e2cc3e0a1fe58bb4eb778df636d81e1ca18044ef7f9d384c6d00eb2d1d630bda",
            parser_sha256: "f19eef4ed5d0d5a6fa25ea32c76791464090d0dc2d51d14419848310c38ff477",
            scanner_sha256: Some(
                "e0468515bfc343765c349fe59f9447614cb3fa4edfee0856750eeda1e5ac43d1",
            ),
        },
        GrammarFamily::NQuadsDgraph => GrammarIdentity {
            language_id: "nquads-dgraph",
            grammar_version: "0.1.0",
            source_package_sha256: "e995cacf76c5045138fdfb948e62796772c8a149d9fa09b3500944cb5561c758",
            parser_sha256: "e39ff6358d3f7c74835e0fd778071ec715f8740e08819a99f98cc8d0655b5dfe",
            scanner_sha256: Some(
                "9c771ecb90f23e6c1a164df4a1e2570f61d181658f947b380bd3ed1fd67ddda7",
            ),
        },
        GrammarFamily::Sparql => GrammarIdentity {
            language_id: "sparql",
            grammar_version: "0.1.0",
            source_package_sha256: "0c17d0beed92c348bdeba51499fbcdc2390c179621f00cd2e974b6e6e18d351d",
            parser_sha256: "c5a21950820f3a167f32ac61d0b710da163fa30290a134770d4fc95904e7a18d",
            scanner_sha256: None,
        },
        GrammarFamily::N3 => GrammarIdentity {
            language_id: "n3",
            grammar_version: "0.1.0",
            source_package_sha256: "1af5b38bcf68e39511130e3603b9c2eeae1f860af0ccd70375374912dd295ff1",
            parser_sha256: "bc6ae706653aa9f154a6c719c37baf3406c59278be59cdc1c4ffefb75ad2a1d8",
            scanner_sha256: None,
        },
        GrammarFamily::Trig => GrammarIdentity {
            language_id: "trig",
            grammar_version: "0.2.0",
            source_package_sha256: "788e4915876fc1541928aaecbc40de8c678fe819e04f1f8619c296f24da687a0",
            parser_sha256: "f7b89111c15b46cacfb8335706b11085efd0d5b0eb9f4a895c285b4464b06af7",
            scanner_sha256: Some(
                "4c5b4edeb9cc9bb40ff49b4285b256ca04e1d32553daff49efe79b9e0655dc9e",
            ),
        },
        GrammarFamily::Turtle => GrammarIdentity {
            language_id: "turtle",
            grammar_version: "0.2.0",
            source_package_sha256: "788e4915876fc1541928aaecbc40de8c678fe819e04f1f8619c296f24da687a0",
            parser_sha256: "f7b89111c15b46cacfb8335706b11085efd0d5b0eb9f4a895c285b4464b06af7",
            scanner_sha256: Some(
                "4c5b4edeb9cc9bb40ff49b4285b256ca04e1d32553daff49efe79b9e0655dc9e",
            ),
        },
        GrammarFamily::Llvm => GrammarIdentity {
            language_id: "llvm",
            grammar_version: "1.1.0",
            source_package_sha256: "f23e6635b1e23b8afff29a2ab954c2e9474b05c8ab449110237b3dee65bcd3cc",
            parser_sha256: "687c30af023b8aad4241cf9badaf62e3c9192a181a8fc1f5a6ea4e4a9592a14c",
            scanner_sha256: None,
        },
        GrammarFamily::TypeSpec => GrammarIdentity {
            language_id: "typespec",
            grammar_version: "0.0.1",
            source_package_sha256: "3fee2e85621c3613e57d035411c685bd1b70adfe0623a754eab388c4fb6bbbfe",
            parser_sha256: "3cd651682b278e8eb1688d9163e3b612f612cab649178d9d0391822addf1848c",
            scanner_sha256: None,
        },
        GrammarFamily::Ron => GrammarIdentity {
            language_id: "ron",
            grammar_version: "0.2.0",
            source_package_sha256: "ae70c4d5ba6744a31342eeab2e7f9656be75f00638d92bbc3f5d14047a3cfb14",
            parser_sha256: "7da2fa169ebeb4e5a0be62feda374536e7bbc8ce031db901613e980d409307f7",
            scanner_sha256: Some(
                "5863e811087bcc0c3fa9d975642c4871528fa3655a87b361de56b239769a2985",
            ),
        },
        GrammarFamily::Wesl => GrammarIdentity {
            language_id: "wesl",
            grammar_version: "0.1.0",
            source_package_sha256: "ed850951a4aa096c75d2aeae88d1ee8592d17e3fdcf883a9eb10e0c89c517ed7",
            parser_sha256: "2f1d0f81397039930bb33670e3e03318363ff3b7edcf961418cf4fd70b2fb2d0",
            scanner_sha256: Some(
                "55d4755fb3deff4cc3eaef5ca3330fb6aa42e7c670de1920ba350c0f5166a221",
            ),
        },
        GrammarFamily::Erb => GrammarIdentity {
            language_id: "erb",
            grammar_version: "0.25.0",
            source_package_sha256: "2925854e6ac4bb6ed993d60532116419dfd42e5d915fbec78aad899df033f9c5",
            parser_sha256: "85f1e912aaaf8bd424180e7712720a2b59f5ccbca3249044f17fa82d07b5614b",
            scanner_sha256: None,
        },
        GrammarFamily::Nushell => GrammarIdentity {
            language_id: "nu",
            grammar_version: "0.0.1",
            source_package_sha256: "a4ca44649c322315171125d5f66ba72e56b2f0e441e2587fe24714a97d06fc92",
            parser_sha256: "7365d87c5c30f2af039963bd163c251dcf70d8f1ed997cb6a7ea399ae837fb58",
            scanner_sha256: Some(
                "a010ea852dbea82325d84d9d0b29e815c1226df1732badaea30c007cd3742da8",
            ),
        },
        GrammarFamily::Handlebars => GrammarIdentity {
            language_id: "handlebars",
            grammar_version: "0.0.1",
            source_package_sha256: "ab59e939ffdc6ed28dbc4ea7ed035dae676bb736a0aaf64a8fbbec48ad89a26f",
            parser_sha256: "324f36fea21e2ca04094714b8aa918ded6703852e35d5206842823d60e438da3",
            scanner_sha256: Some(
                "02e501be6b35c5be5650174974db9b0fc6aacc567285a6e2de7f408079651f68",
            ),
        },
        GrammarFamily::Liquid => GrammarIdentity {
            language_id: "liquid",
            grammar_version: "0.0.1",
            source_package_sha256: "28507e7a6a175b9393139231946360e4a86291f3c710272ce4cd1e19059f42b6",
            parser_sha256: "f0d8b7a6119a357106b0634d8befaa3426b0306044df5593b5235c0d7794a297",
            scanner_sha256: Some(
                "1886ff732ee081cc9c942a05edb968ef9af0df75f986826b3fd53cad9984e201",
            ),
        },
        GrammarFamily::Pug => GrammarIdentity {
            language_id: "pug",
            grammar_version: "0.0.1",
            source_package_sha256: "c89ce3460a16aad511fa6cba2c011fe30e2e39cb7771e7aa09c7caf5d7ce3904",
            parser_sha256: "ab3b9becbe2de196a439a3bf41b0b930cde145c32b12046b980669c30564b976",
            scanner_sha256: Some(
                "3e0c6962da141bac0b0c3a564c73941a7a4e8c1501d74405e647e2d32f35166b",
            ),
        },
        GrammarFamily::Coffeescript => GrammarIdentity {
            language_id: "coffeescript",
            grammar_version: "1.0.0",
            source_package_sha256: "645180057fe7e0aa5d2437c2cc43cb80544fc41d5dc6130d641d87fb9288f392",
            parser_sha256: "599ac2851c774ff389b0bd808ccef69f86ba1c0485f15c80088ff1484791a666",
            scanner_sha256: Some(
                "ce059ce315c3644f832d672ae3903702eec89f8070eac36b603398eb3c8beb9e",
            ),
        },
        GrammarFamily::Meson => GrammarIdentity {
            language_id: "meson",
            grammar_version: "1.0.0",
            source_package_sha256: "431a8a53e397b7dcd14bb8ef72408622745b7dd9355201bdf46fcf4fae5b659b",
            parser_sha256: "976cd4e1376e1e10c84fb5deaccb67027256086baea27bb4695b998d85994e1c",
            scanner_sha256: None,
        },
        GrammarFamily::Gdscript => GrammarIdentity {
            language_id: "gdscript",
            grammar_version: "6.1.0",
            source_package_sha256: "488c04d2d0bc745d905cf35ea60ec35ce2c9c024f97f2550238f3cbb4f10e463",
            parser_sha256: "cc18c78720d6dfc8951e3132e1d3abeeb241b1c16c3ecdd54ff8551ad2017f04",
            scanner_sha256: Some(
                "9cd19de7e118dee560deb187c4114440da8ab9285121a96dd5c6f22f19b4fee1",
            ),
        },
        GrammarFamily::Qsharp => GrammarIdentity {
            language_id: "qsharp",
            grammar_version: "0.2.0",
            source_package_sha256: "e3d9b65ff4c70ff8ac3e624d6be881187867b7715e87318932894e43fe67f045",
            parser_sha256: "49cf44132fc6b46826321dabd90c97e6aa5b1788469fcd34af73796d88010c3a",
            scanner_sha256: Some(
                "5b64d24f020111fe67eccfdb2588fa7b932a48731488935386233e39a04213bf",
            ),
        },
        GrammarFamily::Chapel => GrammarIdentity {
            language_id: "chapel",
            grammar_version: "0.0.1",
            source_package_sha256: "a322530e264cea30fc5cb693ffd04ed66860cf262ad38c4dfa3bde03decb9bb3",
            parser_sha256: "49efe1ae40f8f004d7b5084a2b482004507305913f23c32bb2cc17a5df6cbbd6",
            scanner_sha256: Some(
                "b5c9fd72e07326fa4ed99759156823fd6bdd0fdb34a2f4c0c38fa77186ebb72e",
            ),
        },
        GrammarFamily::StandardMl => GrammarIdentity {
            language_id: "standard-ml",
            grammar_version: "0.25.0",
            source_package_sha256: "f1fca01af0d0766f2553929872f0512590d05ebd10d1bfe4df519d58b89142d9",
            parser_sha256: "303199534db6b4f422182b84fdcdededb5162e1fa7a582f1a664fac55f7c0e08",
            scanner_sha256: Some(
                "6a68dd28fabd46be6199c3ff0e5c7a36cc592948cd0e202c04fd44b8a1d8d587",
            ),
        },
        GrammarFamily::Wat => GrammarIdentity {
            language_id: "webassembly",
            grammar_version: "0.1.0",
            source_package_sha256: "3a95933fe9bafb0214c990ed1b64aa3407fa9dd7ee2a98831f96e1da4d77f166",
            parser_sha256: "ba3659413ddfa7acd66d1739ca96ace762e6d08f2c60a43d22670503fac87ec6",
            scanner_sha256: Some(
                "a963e5418419657958662c536901ec2b06b1ef73daaa220294bfac1747c8c1d1",
            ),
        },
        GrammarFamily::Mojo => GrammarIdentity {
            language_id: "mojo",
            grammar_version: "0.25.0",
            source_package_sha256: "4b55cfd6df9be7f5c2213c6e065bd311b17d5de12f266937af9f5b4fb25fe5fe",
            parser_sha256: "26d160ce6111cbc0e2677a781b7aaa5a60a0c83a1b2a8ca6f89fd6b1f0d4d85d",
            scanner_sha256: Some(
                "bc2ce107fe0e25874a526ea639f7ff26f9a101dee512f48d0dc7effd5c92d22a",
            ),
        },
        GrammarFamily::Hare => GrammarIdentity {
            language_id: "hare",
            grammar_version: "1.0.0",
            source_package_sha256: "effdf64e7d6f3b777ff3eb4be2abe8a891cea0b982904dd6dee852aea387fdaa",
            parser_sha256: "e539db43869662eab9a700e67ea361f61251804cad50e4c91951db578ea26f8f",
            scanner_sha256: None,
        },
        GrammarFamily::Ring => GrammarIdentity {
            language_id: "ring",
            grammar_version: "1.1.1",
            source_package_sha256: "ea35f0aea7883c2b80dc0c2e047004942daa11dbd7c1277c3bc2a46bef125069",
            parser_sha256: "cb5bb1e7683bc8319dd3cff1c63ac9a45ebbc9acb030a719104d63f9acf89c38",
            scanner_sha256: Some(
                "646e1b3f23167d6767d78c10660b1433bd0314d0811959eb82b262cb54522754",
            ),
        },
        GrammarFamily::Modelica => GrammarIdentity {
            language_id: "modelica",
            grammar_version: "0.0.1",
            source_package_sha256: "69e459f26663225b7c72108fbd30ce4eace8ad9c17f1184ad4b295dcd7ae6700",
            parser_sha256: "b447c9dcd8ee7b0ffd385e72bab1fea543495724ae583c58d90687a70f7fa2af",
            scanner_sha256: None,
        },
        GrammarFamily::D => GrammarIdentity {
            language_id: "d",
            grammar_version: "0.8.2",
            source_package_sha256: "e14c52bac0819be1671209289cee8128736cfe26a969a6d55362bc7c98b5c4de",
            parser_sha256: "abe349a6ac5ca070f2b59f81b108f3bb1c216f37598e46d40440e4e048dd8c36",
            scanner_sha256: Some(
                "7cb10b786db2487cb6e5b84bfdb2d4d9dfe4fc99fd8264a3181e7bc2068e953a",
            ),
        },
        GrammarFamily::Zig => GrammarIdentity {
            language_id: "zig",
            grammar_version: "1.1.2",
            source_package_sha256: "e5bc165112d0efca8a1882e84a7b222f3bc9efdc34be2252027fc9c51bdd7a55",
            parser_sha256: "3ddc4d39455fcbce8b30d706f67b0639b5cd887e386076fde3979d815215a626",
            scanner_sha256: None,
        },
        GrammarFamily::Crystal => GrammarIdentity {
            language_id: "crystal",
            grammar_version: "0.0.1",
            source_package_sha256: "2dbe11c4d049948d2b667cd45b96590c9b8902e029552ee0c2c8cfbb5c43dbbf",
            parser_sha256: "b847965437b548e77bbc1a1469e310764c75e05a6613975fc7c11fc95011c032",
            scanner_sha256: Some(
                "72902052dd0ff1a236f05dd504cdcfa1815339bd56be8575e700d708bb18ca4b",
            ),
        },
        GrammarFamily::Cue => GrammarIdentity {
            language_id: "cue",
            grammar_version: "0.2.0",
            source_package_sha256: "957d595e88861fdf80a0d880b50eb7669712012babc398a6243217cb05b542d4",
            parser_sha256: "9301d8d967ad7c86a6f235c83e8951da5cf4adafb26e4fadf6b081fda058035b",
            scanner_sha256: Some(
                "4dbdfcca1c542fb5e9226102d1558d40c22d0a773ecfbefaa97671e91ac7a245",
            ),
        },
        GrammarFamily::Pony => GrammarIdentity {
            language_id: "pony",
            grammar_version: "0.0.3",
            source_package_sha256: "3476689cb3331c29f9adaa65b7514679969b0358564bcaaf9a5edfde6822ccd0",
            parser_sha256: "a97ffae44f76184bd65ec1ebb3856614ac7071d4545b475394f20bef1c0749c8",
            scanner_sha256: Some(
                "715e0a0ad71ec2d4b9c7ea6a3b6b589b9ac08616e7bf3b46e71fe2b6af898bb3",
            ),
        },
        GrammarFamily::Fish => GrammarIdentity {
            language_id: "fish",
            grammar_version: "3.7.0",
            source_package_sha256: "0c2760fdf948fd9ad7e639f30c63b4883ba62742af920f4cf35fa8950e575722",
            parser_sha256: "b94af544be88b0fe26316c806ce5a349c16166030028098eeff7b85b3bc3186e",
            scanner_sha256: Some(
                "ecf7bd668bf07280d468df5dad5fc66ef63952d41fb7db588976205f328ee647",
            ),
        },
        GrammarFamily::Nim => GrammarIdentity {
            language_id: "nim",
            grammar_version: "0.6.2",
            source_package_sha256: "5008548d97680bc3738f4a50dafabedcae6f8f82c3f65c59daf506eb91d2ebc9",
            parser_sha256: "8b8ab9019d9f8d7872862273c77c54fbce801546323722b1b6381b684f88d92f",
            scanner_sha256: Some(
                "4457918faf95b8bb0f7b98e2146bdcaaa3c26249ba499883409105ebdfe25e35",
            ),
        },
        GrammarFamily::Clojure => GrammarIdentity {
            language_id: "clojure",
            grammar_version: "0.0.8",
            source_package_sha256: "9c5f3779b1502abec604979b6115a73fb585558f64d47e61f9fa3be6c0ababa6",
            parser_sha256: "5607db8cc468e6d665cfe392c2a8ad1c9b419e9f2945f1d83eed9a6eaebcedd7",
            scanner_sha256: None,
        },
        GrammarFamily::Racket => GrammarIdentity {
            language_id: "racket",
            grammar_version: "0.25.0",
            source_package_sha256: "c3b1ef220aebf912fc0e19a230e062043d2f129fa7f2865b66306dc5f730b815",
            parser_sha256: "3cbab79ab9bd99684a7de4cb93a0aafd6773bb3ecf6720c59f1b7cdb0ceddd9c",
            scanner_sha256: Some(
                "275f54ccbcfdfd4fa0abd06acfcf9e32817f1ec80d1317be3df67148415f1700",
            ),
        },
        GrammarFamily::Graphql => GrammarIdentity {
            language_id: "graphql",
            grammar_version: "0.0.1",
            source_package_sha256: "cfc60a9394a5c0eca78227ba81633573804ccf91a85dd94de154ecab56b11aeb",
            parser_sha256: "5b56cf9d98c1f70ddf211e4c9271608da158d015eba6e300dd0243b16c1e43d6",
            scanner_sha256: None,
        },
        GrammarFamily::Elixir => GrammarIdentity {
            language_id: "elixir",
            grammar_version: "0.3.5",
            source_package_sha256: "fb7e09181eb45c78d55c96d15f1635af7c66a0e4cee4af3872152674f7d1cfaa",
            parser_sha256: "d1c2000b477e873e44e485f55809e3af7e2bfce83fa4d58cfa3a9f83660e7d79",
            scanner_sha256: Some(
                "2d49d8974f7fdf0d38bdb7ed792f7a60aa87dd087b0c0bb469cd5b138b08ba57",
            ),
        },
        GrammarFamily::Protobuf => GrammarIdentity {
            language_id: "protobuf",
            grammar_version: "0.0.1",
            source_package_sha256: "c769d77682fecd620789db08607db7e0aee26125645bda92f6f1515927d2423e",
            parser_sha256: "0c8fd7157103b28da28f6c63afc321ca434a835ae61ebaa2ae1847e07e5bddf4",
            scanner_sha256: None,
        },
        GrammarFamily::Thrift => GrammarIdentity {
            language_id: "thrift",
            grammar_version: "0.5.0",
            source_package_sha256: "f4cec11118d267928a0471b9b3faad3f24d18201e76d326ed50fc6f878731b82",
            parser_sha256: "4bccae3f435ab44d52a2811728749e59c030b51dcf79f854df813e8496af2047",
            scanner_sha256: None,
        },
        GrammarFamily::Capnp => GrammarIdentity {
            language_id: "capnp",
            grammar_version: "1.5.0",
            source_package_sha256: "5eadccfa26383aca16f8ef7348f8bb174efb1ff51f528432e3e89a22ec96eab4",
            parser_sha256: "cc5771efe4f52ea7f7d4b7aee46979f681180420d8081a4d8407a5ca9af97ea7",
            scanner_sha256: None,
        },
        GrammarFamily::Coq => GrammarIdentity {
            language_id: "coq",
            grammar_version: "0.2.0",
            source_package_sha256: "9811769961dac8af1e1c673588e692e48f5bbe4df8e0db698b659a4a32221323",
            parser_sha256: "61b0322f58bd7f0c6fba25e8e5dac3f62d62ce1d4192fc96a2f89e3dd8b370d0",
            scanner_sha256: None,
        },
        GrammarFamily::V => GrammarIdentity {
            language_id: "v",
            grammar_version: "0.0.6",
            source_package_sha256: "41b362b3f2796828ad87b08f44083ec10c280f0bb4cbf838d83d447591ef5624",
            parser_sha256: "6c25b5ec57aa91ec0d6204208f388be315e9368f6d0e8298f79a12d6dc183040",
            scanner_sha256: None,
        },
        GrammarFamily::Vhdl => GrammarIdentity {
            language_id: "vhdl",
            grammar_version: "2.0.3",
            source_package_sha256: "5eaa9e956b862a7f158d326841de4eeb9e35d3cba262bfeab8f220e77613f854",
            parser_sha256: "1953b218e6f19861094e908f3967f6387d5a72c6b81f41ae0cec8746149671d0",
            scanner_sha256: Some(
                "b98b82c88bb881ff49fb2eea8b6c4e869fd1a923b89f8794a996098b734b8f6c",
            ),
        },
        GrammarFamily::Verilog => GrammarIdentity {
            language_id: "verilog",
            grammar_version: "0.4.1",
            source_package_sha256: "85929d95aed3c1f0b6137d80e22d6fbd852d464bc09e7915480320ffa139855a",
            parser_sha256: "33be40fa3de246ddc819def9d78f6b4c6ab0ffbe21ea6baf7c9246d5b44d2c59",
            scanner_sha256: None,
        },
        GrammarFamily::SystemVerilog => GrammarIdentity {
            language_id: "systemverilog",
            grammar_version: "0.4.1",
            source_package_sha256: "85929d95aed3c1f0b6137d80e22d6fbd852d464bc09e7915480320ffa139855a",
            parser_sha256: "33be40fa3de246ddc819def9d78f6b4c6ab0ffbe21ea6baf7c9246d5b44d2c59",
            scanner_sha256: None,
        },
        GrammarFamily::Eiffel => GrammarIdentity {
            language_id: "eiffel",
            grammar_version: "1.0.0",
            source_package_sha256: "ba0e42b1159dcca70d425be406085b7db30c17746d3fe5d8ff668ea3da54a24a",
            parser_sha256: "42a3c131c91b479b23cbb0e97e82b8612e402d76b4563c1e1589e64cc70117c0",
            scanner_sha256: Some(
                "10ebaa80e0a87eac2319b608d89d539243b6b3ac1060d2c71882bbb620ed2870",
            ),
        },
        GrammarFamily::Julia => GrammarIdentity {
            language_id: "julia",
            grammar_version: "0.25.0",
            source_package_sha256: "4a66664bee7741c0b7d75a3e384338888895e0c2c911a6b05afb6faeec563f6f",
            parser_sha256: "420e28372baae12a7de3009a0dca532b5e99a23c3df9e24c82aa46e9a4e29914",
            scanner_sha256: Some(
                "e6350a2f2725d966115d56142bf4e3e43dc13e3a3060744dd25f695363886e30",
            ),
        },
        GrammarFamily::CMake => GrammarIdentity {
            language_id: "cmake",
            grammar_version: "0.7.5",
            source_package_sha256: "49cb0fc86bafe35be60abd17eece4a21bc9a4abb4ab74dbd105fb413b4e65a4c",
            parser_sha256: "35011d21c98b1435645d6e41ec77e40b0629c819e04b0ede6a9ffc46e17861f1",
            scanner_sha256: Some(
                "4832b8eb26411d8e8ff3a9ee09096c229b26f3ce940f275bf2f165ff00ab7d0f",
            ),
        },
        GrammarFamily::Ocaml => GrammarIdentity {
            language_id: "ocaml",
            grammar_version: "0.25.0",
            source_package_sha256: "544e58ed05a66a74ef293db0c2825003d94c6e8426c38aff5603e3743c183f10",
            parser_sha256: "7af6bd695378fcb00fe138ebe618e6fa1696d5b967a677b6262c470565ac9157",
            scanner_sha256: Some(
                "fa23af8a5db2aaaf7041b60f7e762c23f1b5950388a592e2bc4dcffaffa75f5b",
            ),
        },
        GrammarFamily::OcamlInterface => GrammarIdentity {
            language_id: "ocaml-interface",
            grammar_version: "0.25.0",
            source_package_sha256: "544e58ed05a66a74ef293db0c2825003d94c6e8426c38aff5603e3743c183f10",
            parser_sha256: "ceabd19beddb37631cf79dbe8a037a5549a63aa9e65b08361a37aa5c03b1dfc2",
            scanner_sha256: Some(
                "8ba5a82e6d2a4e9fb8ff2f54c0b3d2bc677625f3509dfdf85fc65bfa7d67d1d5",
            ),
        },
        GrammarFamily::Xml => GrammarIdentity {
            language_id: "xml",
            grammar_version: "0.7.0",
            source_package_sha256: "4e87a41d7b5cb7f3d7f8931db78c4f0050f221257ac65fc0a7a213829ba97ef0",
            parser_sha256: "16829db6dee156badeaf41e8874ab9862df27fd5715ef524932a4c68c4cd4b77",
            scanner_sha256: Some(
                "e5a8595c263774ddaad83ecf906e330832a578f6f231b5c51831ffaa87bda244",
            ),
        },
        GrammarFamily::Dtd => GrammarIdentity {
            language_id: "dtd",
            grammar_version: "0.7.0",
            source_package_sha256: "4e87a41d7b5cb7f3d7f8931db78c4f0050f221257ac65fc0a7a213829ba97ef0",
            parser_sha256: "840fee13647a4124a81deb1ea8527e336c4b2fc884b1b714edb97111b5a46d48",
            scanner_sha256: Some(
                "cdb323ea613368705ade3c6904523848f262db38ee01f5722e2f16e0751bd71c",
            ),
        },
        GrammarFamily::Wgsl => GrammarIdentity {
            language_id: "wgsl",
            grammar_version: "0.0.9",
            source_package_sha256: "4a6bd6793fc477b90b2ded2d5c7f449485e1c19473fad36b90fb8777e0b60b3e",
            parser_sha256: "5b9871e51dccd8b1ee74b5f8c82c425f1fca06bd9ecba70c0269984ba5d068d2",
            scanner_sha256: Some(
                "44ad757cee5a1e0ca4b486805667cbb60029dbd7d7057f7d713cea946ab27f4a",
            ),
        },
        GrammarFamily::Hlsl => GrammarIdentity {
            language_id: "hlsl",
            grammar_version: "0.2.0",
            source_package_sha256: "bc876400ce323fce73c6927f3fff9c92be29fde8ebb90fb60e67542f53c8c516",
            parser_sha256: "e517558d2e54a956326c780e243f48040d7a56df64f86aa359b1479e67dba003",
            scanner_sha256: Some(
                "599f387a256272fe8da1a76d9c1402679882146d9a18a641cb8252a6fae64b37",
            ),
        },
        GrammarFamily::Glsl => GrammarIdentity {
            language_id: "glsl",
            grammar_version: "0.2.0",
            source_package_sha256: "64c10d88da00b674b3e7280b4bfa12650a49f88a1e4c00a55e76798823c83815",
            parser_sha256: "3ac0649813439a3a9180f36ec35ff68067f16f4a3962471fbcb3fbe69579c339",
            scanner_sha256: None,
        },
        GrammarFamily::Assembly => GrammarIdentity {
            language_id: "assembly",
            grammar_version: "0.24.0",
            source_package_sha256: "12f7227bea03c2fca6d073de6cc89170cac01ca6e7c42bbc41dabd34e6efd020",
            parser_sha256: "f2a0a2d4382fa3b1c5e5197e6c89da3ebdd66feca841e6f8dc7217cd1052b96d",
            scanner_sha256: None,
        },
        GrammarFamily::Scheme => GrammarIdentity {
            language_id: "scheme",
            grammar_version: "0.24.7-1",
            source_package_sha256: "d1477c4b209d9db6337e4a646cf8c2134422b432f14c00e74068ef2105829b6f",
            parser_sha256: "e0893150ff554e9d3610119e935cf56532d03b4793617b2989573950e9362df1",
            scanner_sha256: None,
        },
        GrammarFamily::CommonLisp => GrammarIdentity {
            language_id: "common-lisp",
            grammar_version: "0.4.1",
            source_package_sha256: "f07da8ce6df2522d0ae98708338b2cb4b50c0be8ac9e052976ad5736c70bf462",
            parser_sha256: "c4518318808f6f93881d0f4cbcffc068d396ca0ee43ffc48d61962d0484d4e22",
            scanner_sha256: Some(
                "b5b8b12151c53c39302ceec717066da08acd1da5d4f594c58a6dd7fde3749d2e",
            ),
        },
        GrammarFamily::Pascal => GrammarIdentity {
            language_id: "pascal",
            grammar_version: "0.10.2",
            source_package_sha256: "4ce8bf2245c875e3009bb978bc9888c558c5c17c740bdae89e78c3837e0be98a",
            parser_sha256: "8b0944120dabf8281cc089da3fced09acf08259cc1d52794366d82209c9fc0bf",
            scanner_sha256: None,
        },
        GrammarFamily::Sas => GrammarIdentity {
            language_id: "sas",
            grammar_version: "0.4.2",
            source_package_sha256: "8d9e9235ecabaae7f012b1d1b654171cefc4d2ede9b5b994bcbaa582a4405e13",
            parser_sha256: "0f71d657c3e1a971c8330f8ce7734db4d8c1bbe246f0154cc81fb9781ef63879",
            scanner_sha256: Some(
                "26f6979b733de848bdfb8b80af30e37e552f78355e560962028718b9143a1981",
            ),
        },
        GrammarFamily::Apex => GrammarIdentity {
            language_id: "apex",
            grammar_version: "3.0.1",
            source_package_sha256: "13538adab5f9df36571a3f4541b5bc8081b1fc857735db0f1aef397d17b435ed",
            parser_sha256: "17c58f2ef3726022a7b24b5564dadf59d46641e24a1cddf725dc247986b9586e",
            scanner_sha256: None,
        },
        GrammarFamily::FSharpSignature => GrammarIdentity {
            language_id: "fsharp-signature",
            parser_sha256: "3dbb6066529f453c360f261ac9557f5d0ff60e945f5658b6cdd10baae8882f10",
            ..identity_for(GrammarFamily::FSharp)
        },
        GrammarFamily::FSharp => GrammarIdentity {
            language_id: "fsharp",
            grammar_version: "0.3.12",
            source_package_sha256: "813a911d6caba550be7af1b369c15df347f80a07eab8f3720ea9da476693b37a",
            parser_sha256: "237e6520ab73b91bb32a582d3bc96cdc1645e7d9dc813caa26c1947f2bb265a9",
            scanner_sha256: Some(
                "5c67f7662807e744aa1e2e978d3b9edc22d839240d0e63f3dc9334d9e594c18c",
            ),
        },
        GrammarFamily::CobolFree => GrammarIdentity {
            language_id: "cobol-free",
            ..identity_for(GrammarFamily::CobolFixed)
        },
        GrammarFamily::Fortran => GrammarIdentity {
            language_id: "fortran",
            grammar_version: "0.6.0",
            source_package_sha256: "ea5fea41363a9b59666001dc26c4b356d4e164da27c6ce31145e00aba6bf9b16",
            parser_sha256: "2379275cc5e7f0e34258e36b63f4b6ef45d67cb8d02a4d7a68204ece0c53a230",
            scanner_sha256: Some(
                "f84e26bb8d11ba646bd144bff66cec8dbaa683002efbf8849e60e29fbe40104d",
            ),
        },
        GrammarFamily::PlSql => GrammarIdentity {
            language_id: "plsql",
            grammar_version: "0.0.1",
            source_package_sha256: "f3ca99f350039320e3d687eab76b8039195123bc9c3a03f7ccabd221a817e031",
            parser_sha256: "4dfdf07704b94b01163af725f24a28f9ba681e14a0ca89c2397c1346967a45d9",
            scanner_sha256: None,
        },
        GrammarFamily::CobolFixed => GrammarIdentity {
            language_id: "cobol-fixed",
            grammar_version: "0.0.1",
            source_package_sha256: "de05274f23c60ac2cb9a90af56d9eedb6f7aa94e77a1407b87c178202e6eafb8",
            parser_sha256: "c04d6e37a0bb7439f0b9a17a4bf21902c7c9c28d31574fe1a955e6fe930cb088",
            scanner_sha256: Some(
                "76964e7341aff6215906a39ab8864d0c7a2b5423de7234cb913e98a2b0fd8f7b",
            ),
        },
        GrammarFamily::Haskell => GrammarIdentity {
            language_id: "haskell",
            grammar_version: "0.23.1",
            source_package_sha256: "977c51e504548cba13fc27cb5a2edab2124cf6716a1934915d07ab99523b05a4",
            parser_sha256: "279817dd609a854a610bd777a4bbfb8f56ec235568f30be21dbf0de2562aa825",
            scanner_sha256: Some(
                "b42bc2b8ed15d8ea72dbd5806efa6072115c019b893a00cf1d014f3b9a7abec2",
            ),
        },
        GrammarFamily::VisualBasicClassic => GrammarIdentity {
            language_id: "visual-basic-classic",
            ..identity_for(GrammarFamily::Vba)
        },
        GrammarFamily::Groovy => GrammarIdentity {
            language_id: "groovy",
            grammar_version: "0.2.0",
            source_package_sha256: "891a2367f48836c854e84bac87f17513707a65a20dce7cab5707ddde6ca23fe0",
            parser_sha256: "5bf533264696e32e203ebed7fcbb9fc3b5fafbef710b4667c29844358ea1c0e9",
            scanner_sha256: Some(
                "508dab84d07d4f6de074b2b50b3dbfd17eb3f9b905d255245843b60d53adb5f1",
            ),
        },
        GrammarFamily::Vba => GrammarIdentity {
            language_id: "vba",
            grammar_version: "0.14.1",
            source_package_sha256: "058debd1085c94a23989976f4c9289e30bbde00ee5b4e729f8185362ba972560",
            parser_sha256: "98c6aefc3367726224e385adf66b275736a9baa8c9b51cef41719e2646d32451",
            scanner_sha256: None,
        },
        GrammarFamily::Perl => GrammarIdentity {
            language_id: "perl",
            grammar_version: "2.0.0",
            source_package_sha256: "db3cd8574afc19af4d3db44fe0cf94a5e8fc3f4056c0326baf5ba01a29666129",
            parser_sha256: "1317bdaae2f50f5f82b6dbc7176425e9cee64a0dbfbb82aa17959aaefc54f199",
            scanner_sha256: Some(
                "a1e653a42e46ce04d3997467034e500f5f12afed92c98ae215c69d813e303043",
            ),
        },
        GrammarFamily::Matlab => GrammarIdentity {
            language_id: "matlab",
            grammar_version: "1.3.0",
            source_package_sha256: "8e8d8831a78547f54860dd8467166b1ab0c466d03d43c4bb447af55c024281f7",
            parser_sha256: "d13d9cfa1cead80c000e21ed37833df31d910fe531a5cb11165a850c384a4960",
            scanner_sha256: Some(
                "19270c8c225ffa5c1d1ee5bc52e5685f87697823f46aeaacabea1d3f630b3160",
            ),
        },
        GrammarFamily::Nix => GrammarIdentity {
            language_id: "nix",
            grammar_version: "0.3.0",
            source_package_sha256: "4952a9733f3a98f6683a0ccd1035d84ab7a52f7e84eeed58548d86765ad92de3",
            parser_sha256: "d8d70a0f199dd6b03e2c0687bc4ce01e2baa6bb51c903fb78b989c714c06d4b5",
            scanner_sha256: Some(
                "45e12521e8be62ea47525417c64d9372fa34e9e12bff643c430b8b3607be9d56",
            ),
        },
        GrammarFamily::ObjectiveC => GrammarIdentity {
            language_id: "objective-c",
            grammar_version: "3.0.2",
            source_package_sha256: "9ca8bb556423fc176f0535e79d525f783a6684d3c9da81bf9d905303c129e1d2",
            parser_sha256: "cde998db18ae1a4b6bc3a67739b25dd6705a1f7d7288e128b390e1ffa05f1b40",
            scanner_sha256: None,
        },
        GrammarFamily::Astro => GrammarIdentity {
            language_id: "astro",
            grammar_version: "0.1.1",
            source_package_sha256: "794a4a59fc2d88e49b4bc41fef9522d77184a36f4e68bbaf545cd1eb2364c46e",
            parser_sha256: "7935187a9e7a62ffc97c1a3e8476064cf0579354d7f0204405cba1ba9e55387e",
            scanner_sha256: Some(
                "4f1a101e595b078a263edd53192f588624d94112046e223951d90441141639eb",
            ),
        },
        GrammarFamily::Markdown => GrammarIdentity {
            language_id: "markdown",
            grammar_version: "0.5.3",
            source_package_sha256: "2efd398be546456c814598ee56c0f51769a77241511b4a58077815d120afa882",
            parser_sha256: "0f51c93b5d79d08bc74088d91a9aafb7e40ad7e2f169164865c01d392277bb07",
            scanner_sha256: Some(
                "9120998e67c8e97911c89ef78e34ed51e0613421da9df9aba1758907f1f94736",
            ),
        },
        GrammarFamily::PowerShell => GrammarIdentity {
            language_id: "powershell",
            grammar_version: "0.26.4",
            source_package_sha256: "3faf304d44b9ddd4a7d97804bb8de7daf564336dd5a526dc6de5b39238243022",
            parser_sha256: "a24c859e229f39f1c77547fe58b68e29a8368c9e56d1a4e63c38bbd6c287ac2c",
            scanner_sha256: Some(
                "cf366b70e258a0ac1eb264ac0f4165c8f0c1b943d1a6e9db9d291c6cf178221f",
            ),
        },
        GrammarFamily::Dart => GrammarIdentity {
            language_id: "dart",
            grammar_version: "0.2.0",
            source_package_sha256: "325dd1e24ee9ee21111e9c43680ae7d6010aaa9f282b048a99b9c7163c1cf553",
            parser_sha256: "1894ef57f8e0ceb483ccf6d548429517dc42b0d983293ebdb5ff9ff9c612c4a9",
            scanner_sha256: Some(
                "7d9fc9245dc2532bb666f737d4b8c48dc2c465ace4677a17d11496ca1268cbd5",
            ),
        },
        GrammarFamily::Scala => GrammarIdentity {
            language_id: "scala",
            grammar_version: "0.26.2",
            source_package_sha256: "24e0ab4505990bfe30051761d40a7bf4033ce5a81c9eda9e20e987a5cdc84826",
            parser_sha256: "9f6d03fa6c63d2d855b6f9e0368046a58568587eefc38b5e38bdb001e8ec68db",
            scanner_sha256: Some(
                "381caf8b105b7df8691781974d8f150ea81aabb32a3e9f24b87025f32f51515f",
            ),
        },
        GrammarFamily::Solidity => GrammarIdentity {
            language_id: "solidity",
            grammar_version: "1.2.13",
            source_package_sha256: "4eacf8875b70879f0cb670c60b233ad0b68752d9e1474e6c3ef168eea8a90b25",
            parser_sha256: "e71971f6ddc0704e81f4af3f43ecc79793742bb5f1d256a5fdd718aa06d74acb",
            scanner_sha256: None,
        },
        GrammarFamily::R => GrammarIdentity {
            language_id: "r",
            grammar_version: "1.3.0",
            source_package_sha256: "ffc9954ec870dcad6cffdd302b405306c68cf031ed79a78cd9746f6740d9fe20",
            parser_sha256: "43ec2413de8aec823c76e6994991fe07d9877e019ab2e1892534a76ce81a0771",
            scanner_sha256: Some(
                "812287794c71796698c55dc305b4a115149d2d2883ad9490dd4120193887a70c",
            ),
        },
        GrammarFamily::Sql => GrammarIdentity {
            language_id: "sql",
            grammar_version: "0.3.11",
            source_package_sha256: "9d198ad3c319c02e43c21efa1ec796b837afcb96ffaef1a40c1978fbdcec7d17",
            parser_sha256: "0848b6be8ff99184cd27565f8e175571fd5dfaf6128e3d86f7f7291939778cae",
            scanner_sha256: Some(
                "d404489602418e2e65882f709c44c7b4677eb6f92c609c980058851885f306db",
            ),
        },
        GrammarFamily::Html => GrammarIdentity {
            language_id: "html",
            grammar_version: "0.23.2",
            source_package_sha256: "261b708e5d92061ede329babaaa427b819329a9d427a1d710abb0f67bbef63ee",
            parser_sha256: "888cdb697b113cb17295dbf66e05e6b5b81abc8863227a6be1869bd496259490",
            scanner_sha256: Some(
                "03d6f8493b475e742fef692a9b58e9206e7d92b2bef2e4da5272a0ee1285e6ac",
            ),
        },
        GrammarFamily::Yaml => GrammarIdentity {
            language_id: "yaml",
            grammar_version: "0.7.2",
            source_package_sha256: "53c223db85f05e34794f065454843b0668ebc15d240ada63e2b5939f43ce7c97",
            parser_sha256: "f5c51f5010896ead0d4a181a705037e8571eb850693dfb84758dc2dd1e0c7410",
            scanner_sha256: Some(
                "2eb37bb2a185911650bff2fee843979bc5ee45e40fc2e1fd58b709572993165e",
            ),
        },
        GrammarFamily::Toml => GrammarIdentity {
            language_id: "toml",
            grammar_version: "0.7.0",
            source_package_sha256: "e9adc2c898ae49730e857d75be403da3f92bb81d8e37a2f918a08dd10de5ebb1",
            parser_sha256: "100fc1d97bc5dd6bc59e5d186010f505e4e26fcbe835ecfa3f244fe6fea3c002",
            scanner_sha256: Some(
                "b25ff3b5034f40046e9a041d1e9110aa46d081706bbd1b748b480701aa6f5bde",
            ),
        },
        GrammarFamily::Bash => GrammarIdentity {
            language_id: "bash",
            grammar_version: "0.25.1",
            source_package_sha256: "9e5ec769279cc91b561d3df0d8a5deb26b0ad40d183127f409494d6d8fc53062",
            parser_sha256: "87352349129188bcc98c5c18b805e3acc45bdcec936adaf1bd33cb034a5c767f",
            scanner_sha256: Some(
                "351c6947f6c58451e4d6c0e10ad7548cf92f0fefd05ef85afb3faf24c276fa87",
            ),
        },
        GrammarFamily::Json => GrammarIdentity {
            language_id: "json",
            grammar_version: "0.24.8",
            source_package_sha256: "4d727acca406c0020cffc6cf35516764f36c8e3dc4408e5ebe2cb35a947ec471",
            parser_sha256: "a3d0a4fbefb13d518e8e46b9b18b9b8bb16ece184faa3a543a4bbe18b466f7db",
            scanner_sha256: None,
        },
        GrammarFamily::JsonSchema => GrammarIdentity {
            language_id: "json-schema",
            ..identity_for(GrammarFamily::Json)
        },
        GrammarFamily::Jsonc => GrammarIdentity {
            language_id: "jsonc",
            ..identity_for(GrammarFamily::Json)
        },
        GrammarFamily::Css => GrammarIdentity {
            language_id: "css",
            grammar_version: "0.25.0",
            source_package_sha256: "a5cbc5e18f29a2c6d6435891f42569525cf95435a3e01c2f1947abcde178686f",
            parser_sha256: "3563840da71829c8f883a262ead2cd7127e4a2ac09825b0a67484eebbcd40e58",
            scanner_sha256: Some(
                "6be764da4d1deb1d8561e1388cce38f2ca5d9312fc97d371b38afe96655a4ec1",
            ),
        },
        GrammarFamily::Swift => GrammarIdentity {
            language_id: "swift",
            grammar_version: "0.7.3",
            source_package_sha256: "fe36052155b9dd69ca82b3b8f1b4ccfb2d867125ac1a4db1dd7331829242668c",
            parser_sha256: "d3edff6effe31b9a507f496577407987343b101b23eb7bee7a9b050e8ab5d27a",
            scanner_sha256: Some(
                "de87dbc697465445bb45e86dc002859eaae6f64bf102acd3beeab4e044c906e7",
            ),
        },
        GrammarFamily::Ruby => GrammarIdentity {
            language_id: "ruby",
            grammar_version: "0.23.1",
            source_package_sha256: "be0484ea4ef6bb9c575b4fdabde7e31340a8d2dbc7d52b321ac83da703249f95",
            parser_sha256: "4ce468358b6f4e25a35c8cf6bc0eaf60665bc22d602f8c939323c2347255cd15",
            scanner_sha256: Some(
                "e7a6196d6e78bf4c6728502e924c867dee5d851c6253e43fcdb8ba169009bc58",
            ),
        },
        GrammarFamily::Lua => GrammarIdentity {
            language_id: "lua",
            grammar_version: "0.5.0",
            source_package_sha256: "8daaf5f4235188a58603c39760d5fa5d4b920d36a299c934adddae757f32a10c",
            parser_sha256: "933206d96a78f7785c13b2600182f1527dcd755c200b1271bb5bc4d8da4b17b3",
            scanner_sha256: Some(
                "35bbd630b5a7421d46d2e91185eeea09bf78565d44cb676b63ca20d0f1b54bbd",
            ),
        },
        GrammarFamily::Rust => GrammarIdentity {
            language_id: "rust",
            grammar_version: "0.24.2",
            source_package_sha256: "439e577dbe07423ec2582ac62c7531120dbfccfa6e5f92406f93dd271a120e45",
            parser_sha256: "9602518f9e57919910bf0e777e52f6bfc9325d4c182e998bdb4efd5682b76e4a",
            scanner_sha256: Some(
                "9609a2f92dbb7c32bc056fd8fb94e5478428f04496696aa08b048a9b66caf283",
            ),
        },
        GrammarFamily::Abap => GrammarIdentity {
            language_id: "abap",
            grammar_version: "0.1.0",
            source_package_sha256: "bf01b588cb9bb316f4659129e910f36889737d2ad105a163b5d0c7786cf4ceb2",
            parser_sha256: "9a0a63e49ad1d51f22ff77aab77736fb715f9fb844e032f5b32ad0245a78219b",
            scanner_sha256: Some(
                "521500b65097deab41f8a29e387296e245f9ffa1167ad593105b8a75b454a087",
            ),
        },
        GrammarFamily::ActionScript => GrammarIdentity {
            language_id: "actionscript",
            grammar_version: "0.1.0",
            source_package_sha256: "ed6d82800eeb27dd38dc68760125cf9a7c9ef7a40e569a39f67458b3244008ef",
            parser_sha256: "f4b778c44dfaa3e05fe4681afb527ffb23ae3531de7954183a598f121523b70e",
            scanner_sha256: None,
        },
        GrammarFamily::Hack => GrammarIdentity {
            language_id: "hack",
            grammar_version: "0.0.4",
            source_package_sha256: "4b25ce9be2c99e229994f1d25085aca457482b84895ae298f9cd4363dc6c2d9a",
            parser_sha256: "d3c9389eb2ccaf13de95c0465e71306a187886300507c8812bf69101978aba5a",
            scanner_sha256: Some(
                "6d003ff56371b4ee31252ecfab216dccd2ce22ddcbafb482ca167fca77d5b199",
            ),
        },
        GrammarFamily::Slang => GrammarIdentity {
            language_id: "slang",
            grammar_version: "0.3.1",
            source_package_sha256: "aed2c983b8e262e2f244c97b07509b7365fded0b380a84232403f973d7e267c3",
            parser_sha256: "41c8d8ccdb61a7a33862a247d60937b5340fae2c88d6d98845f2066bcb7c1ebd",
            scanner_sha256: Some(
                "0677add09045c9a9e4aee731462b205101fe09929c94351cbff79d8f98fd68e0",
            ),
        },
        GrammarFamily::Svelte => GrammarIdentity {
            language_id: "svelte",
            grammar_version: "1.0.2",
            source_package_sha256: "8a655d4f162bb2e455c704cbea83aa7da52554f14f7c745d12ee9c449352085a",
            parser_sha256: "76778ca4d425582cad25f725c6dbea6b87c1710a8f4089c24eadfbd516d2ef03",
            scanner_sha256: Some(
                "d7e3d2f2bf29ce8ab262f2de67a09eec725839bade6865afe01cb6151b55bd04",
            ),
        },
        GrammarFamily::Jsonnet => GrammarIdentity {
            language_id: "jsonnet",
            grammar_version: "0.0.1",
            source_package_sha256: "4ef45b8012fbb3c6af8a5ba11c35bce80bd0fbbc18210d327c263548f5e92685",
            parser_sha256: "bad88d5804d54f571ae493db94c4f7684ffab444b7ae500706aa79190c1450e9",
            scanner_sha256: Some(
                "5d804ab25e85115a9cd23103b7d8abdb8160a45ea085b31e01fbc8cca94d034d",
            ),
        },
        GrammarFamily::Starlark => GrammarIdentity {
            language_id: "starlark",
            grammar_version: "1.3.0",
            source_package_sha256: "815314d7d23438c617a9ab1a22dd08a38d8e36ab0db4d477b1982d5257ebf92a",
            parser_sha256: "29b53805261f811a60ab5d4ab091b6863110e595ed05c4e2b683c84b02845a21",
            scanner_sha256: Some(
                "c3032b6d5ef796cd7bfe518982c9ca1254fbe79b3b20d0f2eb070318e22d61be",
            ),
        },
        GrammarFamily::Q => GrammarIdentity {
            language_id: "q",
            grammar_version: "0.2.12",
            source_package_sha256: "c86d0df58a627e695c24faa574dc9e267e1f13705c9db508ca9c433b64913c4d",
            parser_sha256: "fae6147004d7411ca4d7072e9a4ae232ec03b454ded1faeba5de7b9ffd5c1126",
            scanner_sha256: Some(
                "365ca4540a5388732df6c4675e810b79cf5402798d73dc4f1272e37f07cd51e6",
            ),
        },
        GrammarFamily::VbNet => GrammarIdentity {
            language_id: "visual-basic-dotnet",
            grammar_version: "0.3.0",
            source_package_sha256: "540edf7fee54a9455237d6b2693fe405a42d69410c433f2685c88ebcc71ee35d",
            parser_sha256: "b5ef8f3545cd756754f30d1fa4b075baf89622c4d398eb8a2f525fbb4e09dea4",
            scanner_sha256: None,
        },
        GrammarFamily::Vento => GrammarIdentity {
            language_id: "vento",
            grammar_version: "0.21.0",
            source_package_sha256: "e60fffdf5c269b17061b6bdc2f2421c944c7769a2b4f9803b1cadba419b1f088",
            parser_sha256: "c78e775f442ddbc529405f61ac90e7bc5be9199ab262473547997c708d945840",
            scanner_sha256: Some(
                "6c137960d69d7f10c128758039cf540a1ac35d471242e85ef6239795e997ede6",
            ),
        },
        GrammarFamily::Gyp => GrammarIdentity {
            language_id: "gyp",
            ..identity_for(GrammarFamily::Python)
        },
        GrammarFamily::Python => GrammarIdentity {
            language_id: "python",
            grammar_version: "0.25.0",
            source_package_sha256: "6bf85fd39652e740bf60f46f4cda9492c3a9ad75880575bf14960f775cb74a1c",
            parser_sha256: "a895f10b3cf7b2608f3283b43cd5cfed70971c7ee4a0136abbaaccbc4a7a25e0",
            scanner_sha256: Some(
                "6db82134ac2d4c90a1a1475487a625cface02662ebda9b7478cad9c7147e9afe",
            ),
        },
        GrammarFamily::JavaScript => GrammarIdentity {
            language_id: "javascript",
            grammar_version: "0.23.2",
            source_package_sha256: "6c5f76ed8d947a75cc446d5fccd8b602ebf0cde64ccf2ffa434d873d7a575eff",
            parser_sha256: "6c43e83cd3ff4520dae1174dede3a63cc460853902df40ebd9771dc2cb294eea",
            scanner_sha256: Some(
                "d563cd30b2f39718c9ae4292795c5ce03a2ad01954ba3a86ef84c2781a736673",
            ),
        },
        GrammarFamily::Java => GrammarIdentity {
            language_id: "java",
            grammar_version: "0.23.5",
            source_package_sha256: "0aa6cbcdc8c679b214e616fd3300da67da0e492e066df01bcf5a5921a71e90d6",
            parser_sha256: "4add5150cf4531eb5dd97f3343dcf65cd11704c84711348b328582b83424a0e4",
            scanner_sha256: None,
        },
        GrammarFamily::Go => GrammarIdentity {
            language_id: "go",
            grammar_version: "0.25.0",
            source_package_sha256: "c8560a4d2f835cc0d4d2c2e03cbd0dde2f6114b43bc491164238d333e28b16ea",
            parser_sha256: "3dbf6ed1238b5dfcf2be4d2f2d4cb27a14d34f34d7784eccccbfd532fd4a6d85",
            scanner_sha256: None,
        },
        GrammarFamily::TypeScript => GrammarIdentity {
            language_id: "typescript",
            grammar_version: "0.23.2",
            source_package_sha256: "6c5f76ed8d947a75cc446d5fccd8b602ebf0cde64ccf2ffa434d873d7a575eff",
            parser_sha256: "2f6b9c7aa2658a547c16bb1416a5f1d024cc5b4714b7e6a0a322875629628897",
            scanner_sha256: Some(
                "9125013b42cb888379d9be909f1d73dfb75a37626c2cdbf4122718a2b431a6d3",
            ),
        },
        GrammarFamily::C => GrammarIdentity {
            language_id: "c",
            grammar_version: "0.24.2",
            source_package_sha256: "a9b2eb57a55fed6b00812912e730b7a275cf4fe98bfd6a5d76263d4438371728",
            parser_sha256: "f2883ff9b21f4a5bd5553c1b10366c418947d17a7bc6bf256124a7542f079dd2",
            scanner_sha256: None,
        },
        GrammarFamily::Cuda => GrammarIdentity {
            language_id: "cuda",
            grammar_version: "0.21.2",
            source_package_sha256: "b1b6d98a9b660274093d5ee69dffa6ee4cdc077a9814647ac42d8e249f0dd990",
            parser_sha256: "eb8a71550508fae0ce6b9602f3d77006e19af79417e424a9d8c944498a40adf2",
            scanner_sha256: Some(
                "de3ba63fcc30ce1a8b46acbda35bf72e64c69bde79ebfb3b6a3e1f7c61b44ba8",
            ),
        },
        GrammarFamily::Cpp => GrammarIdentity {
            language_id: "cpp",
            grammar_version: "0.23.4",
            source_package_sha256: "df2196ea9d47b4ab4a31b9297eaa5a5d19a0b121dceb9f118f6790ad0ab94743",
            parser_sha256: "2a35a43b4af6c9f7b69624ac00c2c50808912591450dc79c05dea03ac1bae814",
            scanner_sha256: Some(
                "cf60387d290271f4d2fb558d0569b2b9ef879cb72206a9df5cc73b0b1a4b20ff",
            ),
        },
        GrammarFamily::CSharp => GrammarIdentity {
            language_id: "csharp",
            grammar_version: "0.23.5",
            source_package_sha256: "c1aac67f1ad71de1d6d39708d34811081c26dfa495658de6c14c34200849357c",
            parser_sha256: "0a2651e49de7c7237c535c41a132a7ec0424da79d12f197f1df3edd7d6ea4427",
            scanner_sha256: Some(
                "00920daa0fdf3050d441475e8effe996b60ee8acc1bdbcbbc4c83d56a6987705",
            ),
        },
        GrammarFamily::Kotlin => GrammarIdentity {
            language_id: "kotlin",
            grammar_version: "1.1.0",
            source_package_sha256: "e800ebbda938acfbf224f4d2c34947a31994b1295ee6e819b65226c7b51b4450",
            parser_sha256: "9ff65161845b9e9c9d62c12e9a4e4b8d8628bdc31c681ec7e6b4bd3bd6444cb3",
            scanner_sha256: Some(
                "5af71032fe989585df36794613be243d4b2987aa954ec2d975a60fc97e1dd48b",
            ),
        },
        GrammarFamily::Php => GrammarIdentity {
            language_id: "php",
            grammar_version: "0.24.2",
            source_package_sha256: "0d8c17c3ab69052c5eeaa7ff5cd972dd1bc25d1b97ee779fec391ad3b5df5592",
            parser_sha256: "59ad8e5e4fde3fe60687a488ab8420612840cc966b83739af1b3a4317ed27ec6",
            scanner_sha256: Some(
                "58c92cafe4ebda509c3ad3864fa6fc0e9877bbac26e17a03d23ea2101c291ad5",
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use super::*;

    #[test]
    fn tsx_native_selection_preserves_declared_language_and_plain_typescript_syntax() {
        for (family, path, expected) in [
            (GrammarFamily::TypeScript, "tsx", GrammarFamily::TypeScript),
            (
                GrammarFamily::TypeScript,
                "view.tsx",
                GrammarFamily::JavaScript,
            ),
            (
                GrammarFamily::TypeScript,
                "view.TSX",
                GrammarFamily::JavaScript,
            ),
            (
                GrammarFamily::TypeScript,
                "view.tsx/file.ts",
                GrammarFamily::TypeScript,
            ),
            (
                GrammarFamily::TypeScript,
                "convert.mts",
                GrammarFamily::TypeScript,
            ),
            (
                GrammarFamily::TypeScript,
                "convert.cts",
                GrammarFamily::TypeScript,
            ),
            (GrammarFamily::Rust, "view.tsx", GrammarFamily::Rust),
            (GrammarFamily::Cpp, "source.cuh", GrammarFamily::Cuda),
            (GrammarFamily::Cpp, "source.CUH", GrammarFamily::Cuda),
            (GrammarFamily::Cpp, "source.cuh.cpp", GrammarFamily::Cpp),
            (GrammarFamily::Cuda, "source.cu", GrammarFamily::Cuda),
        ] {
            assert_eq!(native_family_for_source(family, path), expected, "{path}");
        }
    }

    #[test]
    fn registry_contains_each_audited_family_once_with_checked_abi() {
        let registry = GrammarRegistry::audited().expect("audited grammars initialize");

        let expected_families = [
            GrammarFamily::Dql,
            GrammarFamily::NTriples,
            GrammarFamily::NQuads,
            GrammarFamily::NQuadsDgraph,
            GrammarFamily::Sparql,
            GrammarFamily::N3,
            GrammarFamily::Trig,
            GrammarFamily::Turtle,
            GrammarFamily::TypeSpec,
            GrammarFamily::Llvm,
            GrammarFamily::Graphql,
            GrammarFamily::Elixir,
            GrammarFamily::Ron,
            GrammarFamily::Wesl,
            GrammarFamily::Erb,
            GrammarFamily::Nushell,
            GrammarFamily::Idris,
            GrammarFamily::Sed,
            GrammarFamily::Wolfram,
            GrammarFamily::Pug,
            GrammarFamily::Liquid,
            GrammarFamily::Handlebars,
            GrammarFamily::Lean,
            GrammarFamily::Dockerfile,
            GrammarFamily::Coffeescript,
            GrammarFamily::Meson,
            GrammarFamily::Gdscript,
            GrammarFamily::Qsharp,
            GrammarFamily::Chapel,
            GrammarFamily::StandardMl,
            GrammarFamily::Wat,
            GrammarFamily::Mojo,
            GrammarFamily::Haxe,
            GrammarFamily::Qml,
            GrammarFamily::Modelica,
            GrammarFamily::Ring,
            GrammarFamily::Hare,
            GrammarFamily::D,
            GrammarFamily::Hcl,
            GrammarFamily::Ada,
            GrammarFamily::Zig,
            GrammarFamily::Crystal,
            GrammarFamily::Cue,
            GrammarFamily::Pony,
            GrammarFamily::Fish,
            GrammarFamily::Nim,
            GrammarFamily::Clojure,
            GrammarFamily::Racket,
            GrammarFamily::Protobuf,
            GrammarFamily::Thrift,
            GrammarFamily::Capnp,
            GrammarFamily::Rust,
            GrammarFamily::Python,
            GrammarFamily::Gyp,
            GrammarFamily::JavaScript,
            GrammarFamily::Abap,
            GrammarFamily::ActionScript,
            GrammarFamily::VbNet,
            GrammarFamily::Hack,
            GrammarFamily::Starlark,
            GrammarFamily::Jsonnet,
            GrammarFamily::Svelte,
            GrammarFamily::Slang,
            GrammarFamily::Q,
            GrammarFamily::Vento,
            GrammarFamily::Java,
            GrammarFamily::Apex,
            GrammarFamily::Go,
            GrammarFamily::TypeScript,
            GrammarFamily::C,
            GrammarFamily::Cpp,
            GrammarFamily::Cuda,
            GrammarFamily::CSharp,
            GrammarFamily::Kotlin,
            GrammarFamily::Php,
            GrammarFamily::Lua,
            GrammarFamily::Ruby,
            GrammarFamily::Swift,
            GrammarFamily::Css,
            GrammarFamily::Bash,
            GrammarFamily::Json,
            GrammarFamily::Jsonc,
            GrammarFamily::JsonSchema,
            GrammarFamily::Toml,
            GrammarFamily::Yaml,
            GrammarFamily::Html,
            GrammarFamily::Sql,
            GrammarFamily::R,
            GrammarFamily::Solidity,
            GrammarFamily::Scala,
            GrammarFamily::Dart,
            GrammarFamily::PowerShell,
            GrammarFamily::Markdown,
            GrammarFamily::Astro,
            GrammarFamily::ObjectiveC,
            GrammarFamily::Nix,
            GrammarFamily::Matlab,
            GrammarFamily::Perl,
            GrammarFamily::Groovy,
            GrammarFamily::Vba,
            GrammarFamily::VisualBasicClassic,
            GrammarFamily::Haskell,
            GrammarFamily::FSharp,
            GrammarFamily::FSharpSignature,
            GrammarFamily::CobolFixed,
            GrammarFamily::CobolFree,
            GrammarFamily::Fortran,
            GrammarFamily::PlSql,
            GrammarFamily::Sas,
            GrammarFamily::Pascal,
            GrammarFamily::CommonLisp,
            GrammarFamily::Assembly,
            GrammarFamily::Scheme,
            GrammarFamily::Ocaml,
            GrammarFamily::OcamlInterface,
            GrammarFamily::Glsl,
            GrammarFamily::Hlsl,
            GrammarFamily::Wgsl,
            GrammarFamily::Xml,
            GrammarFamily::Dtd,
            GrammarFamily::CMake,
            GrammarFamily::Julia,
            GrammarFamily::Eiffel,
            GrammarFamily::Coq,
            GrammarFamily::Vhdl,
            GrammarFamily::Verilog,
            GrammarFamily::SystemVerilog,
            GrammarFamily::V,
        ];
        let actual_families = registry
            .descriptors()
            .iter()
            .map(GrammarDescriptor::family)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(registry.descriptors().len(), expected_families.len());
        assert_eq!(actual_families.len(), expected_families.len());
        assert_eq!(actual_families, expected_families.into_iter().collect());
        for family in expected_families {
            let descriptor = registry.get(family).expect("family is registered");
            assert!(
                (TREE_SITTER_MIN_ABI..=TREE_SITTER_MAX_ABI).contains(&descriptor.abi_version())
            );
            assert_eq!(descriptor.encoding().as_str(), "utf-8");
            assert_eq!(descriptor.grammar_source_sha256().len(), 64);
            assert!(
                descriptor
                    .grammar_source_sha256()
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
            );
        }
    }

    #[test]
    fn jsonc_has_distinct_language_and_shared_authenticated_native_inputs() {
        let registry = GrammarRegistry::audited().unwrap();
        let json = registry.get(GrammarFamily::Json).unwrap();
        let jsonc = registry.get(GrammarFamily::Jsonc).unwrap();
        assert_eq!(json.language().as_str(), "json");
        assert_eq!(jsonc.language().as_str(), "jsonc");
        assert_eq!(json.grammar_version(), jsonc.grammar_version());
        assert_eq!(json.grammar_source_sha256(), jsonc.grammar_source_sha256());
        assert_eq!(json.parser_sha256(), jsonc.parser_sha256());
        assert_eq!(json.scanner_sha256(), jsonc.scanner_sha256());
        assert_eq!(json.abi_version(), jsonc.abi_version());
    }

    #[test]
    fn vento_uses_its_pinned_native_parser_and_reviewed_scanner() {
        let registry = GrammarRegistry::audited().unwrap();
        let vento = registry.get(GrammarFamily::Vento).unwrap();
        assert_eq!(vento.language().as_str(), "vento");
        assert_eq!(vento.grammar_version(), "0.21.0");
        assert_eq!(vento.abi_version(), 15);
        assert_eq!(
            vento.parser_sha256(),
            "c78e775f442ddbc529405f61ac90e7bc5be9199ab262473547997c708d945840"
        );
        assert_eq!(
            vento.scanner_sha256(),
            Some("6c137960d69d7f10c128758039cf540a1ac35d471242e85ef6239795e997ede6")
        );
        assert_ne!(
            vento.parser_sha256(),
            registry.get(GrammarFamily::Html).unwrap().parser_sha256()
        );
    }

    #[test]
    fn gyp_is_a_distinct_profile_of_the_authenticated_python_native_grammar() {
        let registry = GrammarRegistry::audited().unwrap();
        let python = registry.get(GrammarFamily::Python).unwrap();
        let gyp = registry.get(GrammarFamily::Gyp).unwrap();
        assert_eq!(gyp.language().as_str(), "gyp");
        assert_eq!(gyp.family(), GrammarFamily::Gyp);
        assert_eq!(gyp.grammar_version(), python.grammar_version());
        assert_eq!(gyp.grammar_source_sha256(), python.grammar_source_sha256());
        assert_eq!(gyp.parser_sha256(), python.parser_sha256());
        assert_eq!(gyp.scanner_sha256(), python.scanner_sha256());
        assert_eq!(gyp.abi_version(), 15);
        assert_eq!(gyp.abi_version(), python.abi_version());
    }

    #[test]
    fn graphql_identity_uses_the_exact_local_abi14_source() {
        let registry = GrammarRegistry::audited().unwrap();
        let grammar = registry.get(GrammarFamily::Graphql).unwrap();
        assert_eq!(grammar.language().as_str(), "graphql");
        assert_eq!(grammar.grammar_version(), "0.0.1");
        assert_eq!(grammar.abi_version(), 14);
        assert_eq!(
            grammar.parser_sha256(),
            "5b56cf9d98c1f70ddf211e4c9271608da158d015eba6e300dd0243b16c1e43d6"
        );
        assert_eq!(grammar.scanner_sha256(), None);
    }

    #[test]
    fn thrift_identity_uses_the_exact_reviewed_local_abi14_source() {
        let registry = GrammarRegistry::audited().unwrap();
        let grammar = registry.get(GrammarFamily::Thrift).unwrap();
        assert_eq!(grammar.language().as_str(), "thrift");
        assert_eq!(grammar.grammar_version(), "0.5.0");
        assert_eq!(grammar.abi_version(), 14);
        assert_eq!(
            grammar.parser_sha256(),
            "4bccae3f435ab44d52a2811728749e59c030b51dcf79f854df813e8496af2047"
        );
        assert_eq!(grammar.scanner_sha256(), None);
    }

    #[test]
    fn capnp_identity_uses_the_exact_local_abi14_source() {
        let registry = GrammarRegistry::audited().unwrap();
        let grammar = registry.get(GrammarFamily::Capnp).unwrap();
        assert_eq!(grammar.language().as_str(), "capnp");
        assert_eq!(grammar.grammar_version(), "1.5.0");
        assert_eq!(grammar.abi_version(), 14);
        assert_eq!(
            grammar.parser_sha256(),
            "cc5771efe4f52ea7f7d4b7aee46979f681180420d8081a4d8407a5ca9af97ea7"
        );
        assert_eq!(grammar.scanner_sha256(), None);
    }

    #[test]
    fn ocaml_profiles_keep_distinct_factories_and_shared_source_identity() {
        let registry = GrammarRegistry::audited().unwrap();
        let implementation = registry.get(GrammarFamily::Ocaml).unwrap();
        let interface = registry.get(GrammarFamily::OcamlInterface).unwrap();
        assert_eq!(implementation.language().as_str(), "ocaml");
        assert_eq!(interface.language().as_str(), "ocaml-interface");
        assert_eq!(implementation.grammar_version(), "0.25.0");
        assert_eq!(
            implementation.grammar_version(),
            interface.grammar_version()
        );
        assert_eq!(
            implementation.grammar_source_sha256(),
            interface.grammar_source_sha256()
        );
        assert_ne!(implementation.parser_sha256(), interface.parser_sha256());
        assert_ne!(implementation.scanner_sha256(), interface.scanner_sha256());
        assert_eq!(implementation.abi_version(), 15);
        assert_eq!(interface.abi_version(), 15);
        assert_ne!(
            language_for(GrammarFamily::Ocaml),
            language_for(GrammarFamily::OcamlInterface)
        );
        for family in [
            GrammarFamily::Clojure,
            GrammarFamily::Racket,
            GrammarFamily::Ocaml,
            GrammarFamily::OcamlInterface,
        ] {
            for path in ["written.ml", "written.mli", "unqualified.txt"] {
                assert_eq!(native_family_for_source(family, path), family);
            }
        }
    }

    #[test]
    fn fsharp_profiles_keep_distinct_factories_and_declared_identities() {
        let registry = GrammarRegistry::audited().unwrap();
        let implementation = registry.get(GrammarFamily::FSharp).unwrap();
        let signature = registry.get(GrammarFamily::FSharpSignature).unwrap();
        assert_eq!(implementation.language().as_str(), "fsharp");
        assert_eq!(signature.language().as_str(), "fsharp-signature");
        assert_eq!(implementation.grammar_version(), "0.3.12");
        assert_eq!(
            implementation.grammar_version(),
            signature.grammar_version()
        );
        assert_eq!(
            implementation.grammar_source_sha256(),
            signature.grammar_source_sha256()
        );
        assert_ne!(implementation.parser_sha256(), signature.parser_sha256());
        assert_eq!(implementation.scanner_sha256(), signature.scanner_sha256());
        assert_eq!(implementation.abi_version(), 15);
        assert_eq!(signature.abi_version(), 15);
        assert_ne!(
            language_for(GrammarFamily::FSharp),
            language_for(GrammarFamily::FSharpSignature)
        );
        for family in [
            GrammarFamily::Clojure,
            GrammarFamily::Racket,
            GrammarFamily::FSharp,
            GrammarFamily::FSharpSignature,
        ] {
            for path in ["source.fs", "source.fsx", "source.fsi", "unqualified.txt"] {
                assert_eq!(native_family_for_source(family, path), family);
            }
        }
        assert_eq!(
            registry.family_for_language(implementation.language()),
            Some(GrammarFamily::FSharp)
        );
        assert_eq!(
            registry.family_for_language(signature.language()),
            Some(GrammarFamily::FSharpSignature)
        );
    }

    #[test]
    fn cobol_formats_keep_distinct_factories_and_declared_identities() {
        let registry = GrammarRegistry::audited().unwrap();
        let fixed = registry.get(GrammarFamily::CobolFixed).unwrap();
        let free = registry.get(GrammarFamily::CobolFree).unwrap();
        assert_eq!(fixed.language().as_str(), "cobol-fixed");
        assert_eq!(free.language().as_str(), "cobol-free");
        assert_eq!(fixed.grammar_source_sha256(), free.grammar_source_sha256());
        assert_eq!(fixed.parser_sha256(), free.parser_sha256());
        assert_eq!(fixed.scanner_sha256(), free.scanner_sha256());
        assert_eq!(fixed.abi_version(), 14);
        assert_eq!(free.abi_version(), 14);
        assert_ne!(
            language_for(GrammarFamily::CobolFixed),
            language_for(GrammarFamily::CobolFree)
        );
        for family in [
            GrammarFamily::Clojure,
            GrammarFamily::Racket,
            GrammarFamily::CobolFixed,
            GrammarFamily::CobolFree,
        ] {
            for path in ["source.cbl", "source.cob", "unqualified.txt"] {
                assert_eq!(native_family_for_source(family, path), family);
            }
        }
        assert_eq!(
            registry.family_for_language(&LanguageId::new("cobol").unwrap()),
            None
        );
    }

    #[test]
    fn classic_basic_reuses_the_exact_audited_vba_grammar() {
        let registry = GrammarRegistry::audited().unwrap();
        let classic = registry.get(GrammarFamily::VisualBasicClassic).unwrap();
        let vba = registry.get(GrammarFamily::Vba).unwrap();
        assert_eq!(classic.language().as_str(), "visual-basic-classic");
        assert_eq!(vba.language().as_str(), "vba");
        assert_eq!(classic.grammar_version(), vba.grammar_version());
        assert_eq!(classic.grammar_source_sha256(), vba.grammar_source_sha256());
        assert_eq!(classic.parser_sha256(), vba.parser_sha256());
        assert_eq!(classic.scanner_sha256(), vba.scanner_sha256());
        assert_eq!(classic.abi_version(), vba.abi_version());
        assert_eq!(classic.encoding(), vba.encoding());
    }

    #[test]
    fn assembly_descriptor_keeps_exact_static_source_identity() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Assembly).unwrap();
        assert_eq!(descriptor.language().as_str(), "assembly");
        assert_eq!(descriptor.grammar_version(), "0.24.0");
        assert_eq!(descriptor.abi_version(), 14);
        assert_eq!(descriptor.scanner_sha256(), None);
        assert_eq!(
            registry.family_for_language(&LanguageId::new("assembly").unwrap()),
            Some(GrammarFamily::Assembly)
        );
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock = fs::read_to_string(workspace.join("Cargo.lock")).unwrap();
        let (version, registry_checksum) = locked_package(&lock, "tree-sitter-asm");
        assert_eq!(version, descriptor.grammar_version());
        assert_eq!(registry_checksum, None);
        let lock = fs::read_to_string(workspace.join("adapters/grammars.lock")).unwrap();
        let grammar = locked_grammar(&lock, "assembly");
        assert_eq!(
            descriptor.grammar_source_sha256(),
            quoted_field(grammar, "vendored_source_sha256")
        );
        assert_eq!(
            descriptor.parser_sha256(),
            quoted_field(grammar, "parser_sha256")
        );
        assert_eq!(quoted_field(grammar, "scanner_sha256"), "none");
        assert_eq!(
            quoted_field(grammar, "manifest_path"),
            "third_party/tree-sitter-asm-0.24.0/Cargo.toml"
        );
    }

    #[test]
    fn hack_registry_links_its_dedicated_native_factory_and_scanner() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Hack).unwrap();
        assert_eq!(descriptor.language().as_str(), "hack");
        assert_eq!(descriptor.grammar_version(), "0.0.4");
        assert_eq!(descriptor.abi_version(), 13);
        assert!(descriptor.scanner_sha256().is_some());
        assert_eq!(
            registry.family_for_language(&LanguageId::new("hack").unwrap()),
            Some(GrammarFamily::Hack)
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Hack))
            .unwrap();
        let tree = parser
            .parse(
                include_bytes!(
                    "../../../third_party/tree-sitter-hack-0.0.4/tests/fixtures/hack/Node.hack"
                ),
                None,
            )
            .unwrap();
        assert_eq!(tree.root_node().kind(), "script");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        for path in ["src/Node.hack", "legacy.php", "src/Node.hack.bak"] {
            assert_eq!(
                native_family_for_source(GrammarFamily::Hack, path),
                GrammarFamily::Hack
            );
        }
    }

    #[test]
    fn slang_registry_owns_its_paired_parser_and_keeps_glsl_as_a_distinct_backend() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Slang).unwrap();
        assert_eq!(descriptor.language().as_str(), "slang");
        assert_eq!(descriptor.grammar_version(), "0.3.1");
        assert_eq!(descriptor.abi_version(), 15);
        assert_eq!(
            descriptor.grammar_source_sha256(),
            "aed2c983b8e262e2f244c97b07509b7365fded0b380a84232403f973d7e267c3"
        );
        assert_eq!(
            descriptor.scanner_sha256(),
            Some("0677add09045c9a9e4aee731462b205101fe09929c94351cbff79d8f98fd68e0")
        );
        assert_eq!(
            registry.family_for_language(&LanguageId::new("slang").unwrap()),
            Some(GrammarFamily::Slang)
        );
        let native = language_for(GrammarFamily::Slang);
        assert_eq!(native.name(), Some("slang"));
        assert_ne!(native, language_for(GrammarFamily::Glsl));
        assert_ne!(native, language_for(GrammarFamily::Hlsl));
    }

    #[test]
    fn svelte_registry_uses_its_own_paired_native_parser_and_scanner() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Svelte).unwrap();
        assert_eq!(descriptor.language().as_str(), "svelte");
        assert_eq!(descriptor.grammar_version(), "1.0.2");
        assert_eq!(descriptor.abi_version(), 14);
        assert_eq!(
            descriptor.grammar_source_sha256(),
            "8a655d4f162bb2e455c704cbea83aa7da52554f14f7c745d12ee9c449352085a"
        );
        assert_eq!(
            descriptor.scanner_sha256(),
            Some("d7e3d2f2bf29ce8ab262f2de67a09eec725839bade6865afe01cb6151b55bd04")
        );
        assert_eq!(
            registry.family_for_language(&LanguageId::new("svelte").unwrap()),
            Some(GrammarFamily::Svelte)
        );
        let language = language_for(GrammarFamily::Svelte);
        // ABI 14 predates optional native language-name metadata.
        assert_eq!(language.name(), None);
        assert_ne!(language, language_for(GrammarFamily::Html));
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        let tree = parser
            .parse(b"{#if ready}<Panel>text</Panel>{/if}".as_slice(), None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().kind(), "document");
        assert!(tree.root_node().to_sexp().contains("if_statement"));
    }

    #[test]
    fn starlark_registry_uses_its_own_native_language_and_scanner() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Starlark).unwrap();
        assert_eq!(descriptor.language().as_str(), "starlark");
        assert_eq!(descriptor.grammar_version(), "1.3.0");
        assert_eq!(descriptor.abi_version(), 14);
        assert_eq!(
            descriptor.grammar_source_sha256(),
            "815314d7d23438c617a9ab1a22dd08a38d8e36ab0db4d477b1982d5257ebf92a"
        );
        assert_eq!(
            descriptor.scanner_sha256(),
            Some("c3032b6d5ef796cd7bfe518982c9ca1254fbe79b3b20d0f2eb070318e22d61be")
        );
        assert_eq!(
            registry.family_for_language(&LanguageId::new("starlark").unwrap()),
            Some(GrammarFamily::Starlark)
        );
        let language = language_for(GrammarFamily::Starlark);
        // ABI 14 predates optional native language-name metadata.
        assert_eq!(language.name(), None);
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        let tree = parser
            .parse(b"def owned(value):\n    return value\n".as_slice(), None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().kind(), "module");
    }

    #[test]
    fn q_registry_links_its_dedicated_native_factory_and_scanner() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Q).unwrap();
        assert_eq!(descriptor.language().as_str(), "q");
        assert_eq!(descriptor.grammar_version(), "0.2.12");
        assert_eq!(descriptor.abi_version(), 15);
        assert_eq!(
            descriptor.scanner_sha256(),
            Some("365ca4540a5388732df6c4675e810b79cf5402798d73dc4f1272e37f07cd51e6")
        );
        assert_eq!(
            registry.family_for_language(&LanguageId::new("q").unwrap()),
            Some(GrammarFamily::Q)
        );
        for unsupported in ["k", "kdb", "qter"] {
            assert_eq!(
                registry.family_for_language(&LanguageId::new(unsupported).unwrap()),
                None
            );
        }
        let language = language_for(GrammarFamily::Q);
        assert_eq!(language.name(), Some("q"));
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        let original = include_bytes!(
            "../../../third_party/tree-sitter-q-0.2.12/tests/fixtures/torq/symcount.q"
        );
        assert_eq!(original.len(), 329);
        assert_eq!(
            original.windows(2).filter(|pair| *pair == b"\r\n").count(),
            7
        );
        let tree = parser.parse(original, None).unwrap();
        assert_eq!(tree.root_node().kind(), "program");
        assert_eq!(tree.root_node().byte_range(), 0..original.len());
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn actionscript_registry_links_its_own_checked_native_factory() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::ActionScript).unwrap();
        assert_eq!(descriptor.language().as_str(), "actionscript");
        assert_eq!(descriptor.grammar_version(), "0.1.0");
        assert_eq!(descriptor.abi_version(), 15);
        assert_eq!(descriptor.scanner_sha256(), None);
        assert_eq!(
            registry.family_for_language(&LanguageId::new("actionscript").unwrap()),
            Some(GrammarFamily::ActionScript)
        );
        let language = language_for(GrammarFamily::ActionScript);
        assert_eq!(language.name(), Some("actionscript"));
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        let original = include_bytes!(
            "../../../third_party/tree-sitter-actionscript-0.1.0/tests/fixtures/actionscript/IHook.as"
        );
        let tree = parser.parse(original, None).unwrap();
        assert_eq!(tree.root_node().kind(), "program");
        assert!(!tree.root_node().has_error());
        for path in ["source.as", "source.AS", "unqualified.txt"] {
            assert_eq!(
                native_family_for_source(GrammarFamily::ActionScript, path),
                GrammarFamily::ActionScript
            );
        }
    }

    #[test]
    fn published_grammar_metadata_matches_enforced_locks() {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lock = fs::read_to_string(workspace.join("Cargo.lock"))
            .expect("workspace lockfile is readable");
        let grammar_lock = fs::read_to_string(workspace.join("adapters/grammars.lock"))
            .expect("grammar lockfile is readable");
        let (runtime_version, runtime_checksum) = locked_package(&lock, "tree-sitter");
        let runtime_checksum = runtime_checksum.expect("runtime stays registry-backed");
        assert_eq!(runtime_version, crate::TREE_SITTER_RUNTIME_VERSION);
        let runtime_block = grammar_lock
            .split_once("[[grammars]]")
            .map(|(runtime, _grammars)| runtime)
            .expect("grammar lock contains audited grammars");
        assert_eq!(
            quoted_field(runtime_block, "crate_version"),
            crate::TREE_SITTER_RUNTIME_VERSION
        );
        assert_eq!(
            quoted_field(runtime_block, "crates_io_checksum"),
            runtime_checksum
        );

        let registry = GrammarRegistry::audited().expect("audited grammars initialize");
        for (family, language, package) in [
            (GrammarFamily::Dql, "dql", "rootlight-tree-sitter-dql"),
            (
                GrammarFamily::NTriples,
                "ntriples",
                "rootlight-tree-sitter-ntriples",
            ),
            (
                GrammarFamily::NQuads,
                "nquads",
                "rootlight-tree-sitter-nquads",
            ),
            (
                GrammarFamily::NQuadsDgraph,
                "nquads-dgraph",
                "rootlight-tree-sitter-nquads-dgraph",
            ),
            (GrammarFamily::Sparql, "sparql", "tree-sitter-sparql"),
            (GrammarFamily::N3, "n3", "tree-sitter-n3"),
            (GrammarFamily::Trig, "trig", "tree-sitter-turtle"),
            (GrammarFamily::Turtle, "turtle", "tree-sitter-turtle"),
            (GrammarFamily::TypeSpec, "typespec", "tree-sitter-typespec"),
            (GrammarFamily::Ron, "ron", "tree-sitter-ron"),
            (GrammarFamily::Wesl, "wesl", "tree-sitter-wesl"),
            (GrammarFamily::Erb, "erb", "tree-sitter-embedded-template"),
            (GrammarFamily::Hcl, "hcl", "tree-sitter-hcl"),
            (GrammarFamily::Ada, "ada", "tree-sitter-ada"),
            (GrammarFamily::Haxe, "haxe", "tree-sitter-haxe"),
            (
                GrammarFamily::ActionScript,
                "actionscript",
                "tree-sitter-actionscript",
            ),
            (GrammarFamily::Hack, "hack", "tree-sitter-hack"),
            (GrammarFamily::Starlark, "starlark", "tree-sitter-starlark"),
            (GrammarFamily::Jsonnet, "jsonnet", "tree-sitter-jsonnet"),
            (GrammarFamily::Llvm, "llvm", "tree-sitter-llvm"),
            (GrammarFamily::Svelte, "svelte", "tree-sitter-svelte-ng"),
            (GrammarFamily::Slang, "slang", "tree-sitter-slang"),
            (GrammarFamily::Q, "q", "tree-sitter-q"),
            (GrammarFamily::Qml, "qml", "tree-sitter-qmljs"),
            (GrammarFamily::Ring, "ring", "tree-sitter-ring"),
            (
                GrammarFamily::Dockerfile,
                "dockerfile",
                "tree-sitter-dockerfile",
            ),
            (
                GrammarFamily::Coffeescript,
                "coffeescript",
                "tree-sitter-coffeescript",
            ),
            (GrammarFamily::Idris, "idris", "tree-sitter-idris"),
            (GrammarFamily::Sed, "sed", "tree-sitter-gsed"),
            (GrammarFamily::Wolfram, "wolfram", "tree-sitter-wolfram"),
            (GrammarFamily::Pug, "pug", "tree-sitter-pug"),
            (GrammarFamily::Liquid, "liquid", "tree-sitter-liquid"),
            (
                GrammarFamily::Handlebars,
                "handlebars",
                "tree-sitter-glimmer",
            ),
            (GrammarFamily::Lean, "lean", "tree-sitter-lean"),
            (GrammarFamily::Meson, "meson", "tree-sitter-meson"),
            (GrammarFamily::Gdscript, "gdscript", "tree-sitter-gdscript"),
            (GrammarFamily::Qsharp, "qsharp", "tree-sitter-qsharp"),
            (GrammarFamily::Chapel, "chapel", "tree-sitter-chapel"),
            (GrammarFamily::StandardMl, "standard-ml", "tree-sitter-sml"),
            (GrammarFamily::Wat, "webassembly", "tree-sitter-wat"),
            (GrammarFamily::Mojo, "mojo", "tree-sitter-mojo"),
            (GrammarFamily::Hare, "hare", "tree-sitter-hare"),
            (GrammarFamily::Modelica, "modelica", "tree-sitter-modelica"),
            (GrammarFamily::D, "d", "tree-sitter-d"),
            (GrammarFamily::Zig, "zig", "tree-sitter-zig"),
            (GrammarFamily::Crystal, "crystal", "tree-sitter-crystal"),
            (GrammarFamily::Cue, "cue", "tree-sitter-cue"),
            (GrammarFamily::Pony, "pony", "tree-sitter-pony"),
            (GrammarFamily::Fish, "fish", "tree-sitter-fish"),
            (GrammarFamily::Nim, "nim", "tree-sitter-nim"),
            (GrammarFamily::Clojure, "clojure", "tree-sitter-clojure"),
            (GrammarFamily::Racket, "racket", "tree-sitter-racket"),
            (GrammarFamily::Graphql, "graphql", "tree-sitter-graphql"),
            (GrammarFamily::Capnp, "capnp", "tree-sitter-capnp"),
            (GrammarFamily::Rust, "rust", "tree-sitter-rust"),
            (GrammarFamily::Python, "python", "tree-sitter-python"),
            (
                GrammarFamily::JavaScript,
                "javascript",
                "tree-sitter-typescript",
            ),
            (GrammarFamily::Java, "java", "tree-sitter-java"),
            (GrammarFamily::Apex, "apex", "tree-sitter-sfapex"),
            (GrammarFamily::Go, "go", "tree-sitter-go"),
            (
                GrammarFamily::TypeScript,
                "typescript",
                "tree-sitter-typescript",
            ),
            (GrammarFamily::C, "c", "tree-sitter-c"),
            (GrammarFamily::Cpp, "cpp", "tree-sitter-cpp"),
            (GrammarFamily::Cuda, "cuda", "tree-sitter-cuda"),
            (GrammarFamily::CSharp, "csharp", "tree-sitter-c-sharp"),
            (GrammarFamily::Kotlin, "kotlin", "tree-sitter-kotlin-ng"),
            (GrammarFamily::Php, "php", "tree-sitter-php"),
            (GrammarFamily::Lua, "lua", "tree-sitter-lua"),
            (GrammarFamily::Ruby, "ruby", "tree-sitter-ruby"),
            (GrammarFamily::Swift, "swift", "tree-sitter-swift"),
            (GrammarFamily::Css, "css", "tree-sitter-css"),
            (GrammarFamily::Bash, "bash", "tree-sitter-bash"),
            (GrammarFamily::Json, "json", "tree-sitter-json"),
            (GrammarFamily::Toml, "toml", "tree-sitter-toml-ng"),
            (GrammarFamily::Protobuf, "protobuf", "tree-sitter-proto"),
            (GrammarFamily::Thrift, "thrift", "tree-sitter-thrift"),
            (GrammarFamily::Yaml, "yaml", "tree-sitter-yaml"),
            (GrammarFamily::Html, "html", "tree-sitter-html"),
            (GrammarFamily::Sql, "sql", "tree-sitter-sequel"),
            (GrammarFamily::R, "r", "tree-sitter-r"),
            (GrammarFamily::Solidity, "solidity", "tree-sitter-solidity"),
            (GrammarFamily::Scala, "scala", "tree-sitter-scala"),
            (GrammarFamily::Dart, "dart", "tree-sitter-dart"),
            (GrammarFamily::Markdown, "markdown", "tree-sitter-md"),
            (GrammarFamily::Astro, "astro", "tree-sitter-astro-next"),
            (GrammarFamily::ObjectiveC, "objective-c", "tree-sitter-objc"),
            (GrammarFamily::Nix, "nix", "tree-sitter-nix"),
            (GrammarFamily::Matlab, "matlab", "tree-sitter-matlab"),
            (GrammarFamily::Vba, "vba", "tree-sitter-vba"),
            (GrammarFamily::Haskell, "haskell", "tree-sitter-haskell"),
            (GrammarFamily::FSharp, "fsharp", "tree-sitter-fsharp"),
            (
                GrammarFamily::FSharpSignature,
                "fsharp-signature",
                "tree-sitter-fsharp",
            ),
            (
                GrammarFamily::CobolFixed,
                "cobol-fixed",
                "tree-sitter-cobol",
            ),
            (GrammarFamily::CobolFree, "cobol-free", "tree-sitter-cobol"),
            (GrammarFamily::Fortran, "fortran", "tree-sitter-fortran"),
            (GrammarFamily::PlSql, "plsql", "tree-sitter-plsql"),
            (GrammarFamily::Sas, "sas", "tree-sitter-sas"),
            (GrammarFamily::Pascal, "pascal", "tree-sitter-pascal"),
            (GrammarFamily::Assembly, "assembly", "tree-sitter-asm"),
            (GrammarFamily::Glsl, "glsl", "tree-sitter-glsl"),
            (GrammarFamily::Hlsl, "hlsl", "tree-sitter-hlsl"),
            (GrammarFamily::Wgsl, "wgsl", "tree-sitter-wgsl"),
            (GrammarFamily::Xml, "xml", "tree-sitter-xml"),
            (GrammarFamily::Dtd, "dtd", "tree-sitter-xml"),
            (GrammarFamily::CMake, "cmake", "tree-sitter-cmake"),
            (GrammarFamily::Julia, "julia", "tree-sitter-julia"),
            (GrammarFamily::Vhdl, "vhdl", "tree-sitter-vhdl"),
            (GrammarFamily::Eiffel, "eiffel", "tree-sitter-eiffel"),
            (GrammarFamily::Coq, "coq", "tree-sitter-rocq"),
            (GrammarFamily::V, "v", "tree-sitter-v"),
            (
                GrammarFamily::Verilog,
                "verilog",
                "tree-sitter-systemverilog",
            ),
            (
                GrammarFamily::SystemVerilog,
                "systemverilog",
                "tree-sitter-systemverilog",
            ),
            (GrammarFamily::Ocaml, "ocaml", "tree-sitter-ocaml"),
            (
                GrammarFamily::OcamlInterface,
                "ocaml-interface",
                "tree-sitter-ocaml",
            ),
            (
                GrammarFamily::CommonLisp,
                "common-lisp",
                "tree-sitter-commonlisp",
            ),
            (
                GrammarFamily::Scheme,
                "scheme",
                "tree-sitter-scheme-native-local",
            ),
            (GrammarFamily::Perl, "perl", "ts-parser-perl"),
            (
                GrammarFamily::Groovy,
                "groovy",
                "dekobon-tree-sitter-groovy",
            ),
            (
                GrammarFamily::PowerShell,
                "powershell",
                "tree-sitter-powershell",
            ),
        ] {
            let descriptor = registry.get(family).expect("family is registered");
            let (version, source_package_checksum) = locked_package(&lock, package);
            let grammar = locked_grammar(&grammar_lock, language);
            assert_eq!(descriptor.grammar_version(), version);
            if let Some(checksum) = source_package_checksum {
                assert_eq!(descriptor.grammar_source_sha256(), checksum);
            } else {
                // Both registry-derived overrides and unpublished bindings
                // require xtask to verify every checked-in source byte.
                if matches!(
                    family,
                    GrammarFamily::Dql
                        | GrammarFamily::NTriples
                        | GrammarFamily::NQuads
                        | GrammarFamily::NQuadsDgraph
                ) {
                    assert_eq!(
                        quoted_field(grammar, "manifest_path"),
                        format!("native-grammars/{language}/Cargo.toml")
                    );
                } else {
                    assert!(quoted_field(grammar, "manifest_path").starts_with("third_party/"));
                }
            }
            assert_eq!(quoted_field(grammar, "crate_version"), version);
            assert_eq!(
                quoted_field(
                    grammar,
                    if matches!(
                        family,
                        GrammarFamily::Vba | GrammarFamily::FSharp | GrammarFamily::FSharpSignature
                    ) || family.is_cobol()
                        || matches!(
                            family,
                            GrammarFamily::NTriples
                                | GrammarFamily::NQuads
                                | GrammarFamily::NQuadsDgraph
                                | GrammarFamily::Dql
                                | GrammarFamily::Sparql
                                | GrammarFamily::N3
                                | GrammarFamily::Trig
                                | GrammarFamily::Turtle
                                | GrammarFamily::TypeSpec
                                | GrammarFamily::Ron
                                | GrammarFamily::Wesl
                                | GrammarFamily::Erb
                                | GrammarFamily::Cuda
                                | GrammarFamily::Haxe
                                | GrammarFamily::ActionScript
                                | GrammarFamily::Hack
                                | GrammarFamily::Starlark
                                | GrammarFamily::Jsonnet
                                | GrammarFamily::Llvm
                                | GrammarFamily::Svelte
                                | GrammarFamily::Slang
                                | GrammarFamily::Q
                                | GrammarFamily::Qml
                                | GrammarFamily::Ring
                                | GrammarFamily::Dockerfile
                                | GrammarFamily::Coffeescript
                                | GrammarFamily::Pug
                                | GrammarFamily::Liquid
                                | GrammarFamily::Handlebars
                                | GrammarFamily::Wolfram
                                | GrammarFamily::Lean
                                | GrammarFamily::Idris
                                | GrammarFamily::Sed
                                | GrammarFamily::Meson
                                | GrammarFamily::Gdscript
                                | GrammarFamily::Qsharp
                                | GrammarFamily::Chapel
                                | GrammarFamily::StandardMl
                                | GrammarFamily::Wat
                                | GrammarFamily::Mojo
                                | GrammarFamily::Hare
                                | GrammarFamily::Modelica
                                | GrammarFamily::D
                                | GrammarFamily::Hcl
                                | GrammarFamily::Ada
                                | GrammarFamily::Zig
                                | GrammarFamily::Crystal
                                | GrammarFamily::Cue
                                | GrammarFamily::Pony
                                | GrammarFamily::Fish
                                | GrammarFamily::Nim
                                | GrammarFamily::Clojure
                                | GrammarFamily::Racket
                                | GrammarFamily::Graphql
                                | GrammarFamily::Protobuf
                                | GrammarFamily::Thrift
                                | GrammarFamily::Capnp
                                | GrammarFamily::PlSql
                                | GrammarFamily::Apex
                                | GrammarFamily::Sas
                                | GrammarFamily::Pascal
                                | GrammarFamily::CommonLisp
                                | GrammarFamily::Scheme
                                | GrammarFamily::Ocaml
                                | GrammarFamily::OcamlInterface
                                | GrammarFamily::Assembly
                                | GrammarFamily::Glsl
                                | GrammarFamily::Hlsl
                                | GrammarFamily::Wgsl
                                | GrammarFamily::Xml
                                | GrammarFamily::Dtd
                                | GrammarFamily::CMake
                                | GrammarFamily::Julia
                                | GrammarFamily::Eiffel
                                | GrammarFamily::Coq
                                | GrammarFamily::V
                                | GrammarFamily::Verilog
                                | GrammarFamily::Vhdl
                                | GrammarFamily::SystemVerilog
                        )
                    {
                        "vendored_source_sha256"
                    } else {
                        "crates_io_checksum"
                    }
                ),
                descriptor.grammar_source_sha256()
            );
            assert_eq!(
                descriptor.parser_sha256(),
                quoted_field(grammar, "parser_sha256")
            );
            let scanner = quoted_field(grammar, "scanner_sha256");
            assert_eq!(
                descriptor.scanner_sha256(),
                (scanner != "none").then_some(scanner)
            );
        }
    }

    fn locked_grammar<'a>(lock: &'a str, language: &str) -> &'a str {
        let marker = format!("language = \"{language}\"");
        let marker_start = lock
            .find(&marker)
            .unwrap_or_else(|| panic!("locked grammar is present: {language}"));
        let block_start = lock[..marker_start]
            .rfind("[[grammars]]")
            .expect("grammar block starts before its language");
        let block_tail = &lock[block_start..];
        let block_end = block_tail[1..]
            .find("[[grammars]]")
            .map_or(block_tail.len(), |offset| offset + 1);
        &block_tail[..block_end]
    }

    fn locked_package<'a>(lock: &'a str, package: &str) -> (&'a str, Option<&'a str>) {
        let marker = format!("name = \"{package}\"");
        let marker_start = lock.find(&marker).expect("locked package is present");
        let block_start = lock[..marker_start]
            .rfind("[[package]]")
            .expect("package block starts before its name");
        let block_tail = &lock[block_start..];
        let block_end = block_tail[1..]
            .find("[[package]]")
            .map_or(block_tail.len(), |offset| offset + 1);
        let block = &block_tail[..block_end];
        (
            quoted_field(block, "version"),
            block.lines().find_map(|line| {
                line.strip_prefix("checksum = \"")
                    .and_then(|value| value.strip_suffix('"'))
            }),
        )
    }

    fn quoted_field<'a>(block: &'a str, field: &str) -> &'a str {
        let prefix = format!("{field} = \"");
        let value = block
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .expect("locked package field is present");
        value
            .strip_suffix('"')
            .expect("locked package field is quoted")
    }

    #[test]
    fn jsonnet_registry_keeps_native_identity_separate_from_json_and_javascript() {
        let registry = GrammarRegistry::audited().unwrap();
        let descriptor = registry.get(GrammarFamily::Jsonnet).unwrap();
        assert_eq!(descriptor.language().as_str(), "jsonnet");
        assert_eq!(descriptor.grammar_version(), "0.0.1");
        assert_eq!(
            registry.family_for_language(&LanguageId::new("jsonnet").unwrap()),
            Some(GrammarFamily::Jsonnet)
        );
        for foreign in [GrammarFamily::Json, GrammarFamily::JavaScript] {
            assert_ne!(language_for(GrammarFamily::Jsonnet), language_for(foreign));
        }
        assert_eq!(language_for(GrammarFamily::Jsonnet).abi_version(), 15);
    }
}
