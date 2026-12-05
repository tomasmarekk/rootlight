//! Reviewed structural query packs for Rootlight's audited grammars.
//!
//! Native queries and capture indices stay private; runtime extraction sees
//! only the closed, parser-independent role mapping defined here.

use std::{cmp::Ordering, collections::BinaryHeap, ops::ControlFlow, sync::OnceLock};

use rootlight_adapter_sdk::{
    AdapterError, DiagnosticCode, ResourceKind, SinkError, SyntaxFactKind,
};
use rootlight_cancel::{Cancellation, Cancelled};
use tree_sitter::{
    CaptureQuantifier, Query, QueryCapture, QueryCursor, QueryCursorOptions, StreamingIterator,
};

use crate::{GrammarFamily, registry::language_for};

mod abap;
mod actionscript;
mod ada;
mod apex;
mod assembly;
mod bash;
mod bash_calls;
mod bash_module_references;
pub(crate) mod c;
mod c_calls;
mod c_formal_reads;
mod c_parameters;
mod c_variables;
mod capnp;
#[cfg(test)]
mod capture_step_tests;
mod chapel;
mod clojure;
mod cmake;
pub(crate) mod cmake_bindings;
mod cobol;
mod common_lisp;
mod coq;
mod cpp_const_formals;
mod crystal;
mod csharp_formals;
mod cuda;
mod cue;
mod d;
mod dart;
#[cfg(test)]
mod deferred_tests;
mod dql;
pub(crate) mod ecmascript;
mod eiffel;
mod eiffel_formal_reads;
mod elixir;
mod fish;
mod fortran;
mod fortran_calls;
mod fsharp;
mod gdscript;
mod glsl;
mod go_calls;
mod go_formal_reads;
mod go_parameters;
mod graphql;
mod groovy;
mod gyp;
mod hack;
mod hare;
mod haskell;
mod haxe;
mod hcl;
mod hdl;
mod hlsl;
mod html_closing_tags;
pub(crate) mod identity_refusal;
#[cfg(test)]
mod identity_refusal_tests;
mod javascript_default_class_exports;
mod javascript_method_vars;
mod nix_formal_reads;
mod php_ordinary;
mod php_this_calls;
pub(crate) mod ruby_bindings;
pub(crate) mod ruby_formal_receivers;
mod vbnet;
mod vento;
pub use identity_refusal::NativeIdentityRefusalDetails;
use identity_refusal::{IdentityRefusal, RefusalOrigin};
mod coffeescript;
mod dockerfile;
mod erb;
mod font_family;
mod handlebars;
mod idris;
mod java_local_receivers;
mod java_parameters;
mod javascript_const_receivers;
mod json_schema;
mod jsonnet;
mod jsx;
mod julia;
mod lean;
mod liquid;
mod llvm;
mod local_constructor;
mod markdown;
mod matlab;
mod meson;
mod modelica;
mod mojo;
mod n3;
mod nim;
mod nix;
mod nquads;
mod nquads_dgraph;
mod ntriples;
mod nushell;
mod objective_c;
mod ocaml;
mod pascal;
mod perl;
mod plsql;
mod pony;
mod powershell;
mod powershell_formals;
mod protobuf;
mod pug;
mod python_parameters;
pub(crate) use python_parameters::doctest_formals;

pub(crate) fn certify_markdown_python_formals(
    tree: &tree_sitter::Tree,
    source: &[u8],
    captures: &mut Vec<QueryCandidate>,
    maximum: usize,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut formal_reads = python_parameters::CaptureCache::new(source, maximum, true);
    let mut certified = Vec::new();
    let mut spans = std::collections::HashSet::new();
    for read in captures
        .iter()
        .filter(|capture| capture.syntax == "python.written_name_load")
    {
        cancel.check()?;
        let Some(node) = tree
            .root_node()
            .named_descendant_for_byte_range(read.start, read.end)
            .filter(|node| node.start_byte() == read.start && node.end_byte() == read.end)
        else {
            continue;
        };
        let mut reference = *read;
        formal_reads.refine(node, StructuralRole::Reference, &mut reference, cancel)?;
        if formal_reads.exhausted() {
            return Ok(false);
        }
        if reference.syntax == "python.parameter_body" {
            spans
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            if spans.insert((read.start, read.end)) {
                certified
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                reference.required = true;
                certified.push(reference);
            }
        }
    }
    captures.retain(|candidate| {
        !matches!(
            candidate.syntax,
            "python.identifier" | "python.parameter_body"
        ) || candidate.role != StructuralRole::Reference
            || !spans.contains(&(candidate.start, candidate.end))
    });
    captures
        .try_reserve(certified.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    captures.extend(certified);
    Ok(true)
}
mod python_variables;
pub(crate) use python_variables::{
    PythonDoctestNamespace, factory_receiver as python_factory_receiver,
    generic_receiver as python_generic_receiver,
};
mod python_written_effects;
pub(crate) use python_written_effects::{
    first_comprehension_clause as python_first_comprehension_clause,
    written_identifier_load as python_written_identifier_load,
};
mod q;
mod qml;
mod qsharp;
mod r;
mod racket;
mod ring;
mod rust;
mod sas;
mod scala;
mod scala_formals;
mod scheme;
mod sed;
mod sml_wat;
mod sparql;
mod sql;
mod sql_admission;
mod starlark;
pub(crate) const LLVM_FRONTEND_POLICY: &str = llvm::FRONTEND_POLICY;
mod slang;
mod svelte;
mod thrift;
mod trig;
mod turtle;
mod typescript_assignment_writes;
mod typescript_calls;
mod typescript_computed_keys;
mod typescript_computed_methods;
mod typescript_const;
mod typespec;
mod v;
pub(super) mod vba;
mod vba_calls;
mod vhdl;
mod wesl;
mod wgsl;
mod wolfram;
mod xml;
mod yaml;
mod zig;

const QUERY_CURSOR_MATCH_LIMIT: u32 = 4096;
const HARD_MAX_QUERY_MATCHES: usize = 1_048_576;
const HARD_MAX_QUERY_CAPTURES: usize = 2_097_152;
pub(crate) const HARD_MAX_QUERY_FACTS: usize = 1_048_576;
// Optional query work stays proportional to the caller's emission budget;
// identity patterns have their own hard-bounded scan below.
const QUERY_MATCHES_PER_RETAINED_FACT: usize = 64;
const QUERY_CAPTURES_PER_RETAINED_FACT: usize = 128;

const EXPECTED_CAPTURES: [&str; 12] = [
    "call",
    "comment",
    "declaration",
    "definition",
    "documentation",
    "import",
    "module",
    "reference",
    "root",
    "scope",
    "signature",
    "string",
];
const RUST_SPECIAL_CAPTURES: [&str; 4] =
    ["scope_trait", "scope_type", "scoped_call", "test_attribute"];
const TERMINAL_CALL_NAME_CAPTURE: &str = "call_name";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StructuralRole {
    Root,
    Module,
    Declaration,
    Signature,
    Expression,
    Import,
    Scope,
    ScopeTrait,
    ScopeType,
    Definition,
    DefinitionPart,
    Call,
    CallName,
    ScopedCall,
    Reference,
    Comment,
    Documentation,
    StringLiteral,
    TestAttribute,
}

impl StructuralRole {
    fn from_capture_name(name: &str) -> Option<Self> {
        match name {
            "root" => Some(Self::Root),
            "module" => Some(Self::Module),
            "declaration" => Some(Self::Declaration),
            "signature" => Some(Self::Signature),
            "expression" => Some(Self::Expression),
            "import" => Some(Self::Import),
            "scope" => Some(Self::Scope),
            "scope_trait" => Some(Self::ScopeTrait),
            "scope_type" => Some(Self::ScopeType),
            "definition" => Some(Self::Definition),
            "definition_part" => Some(Self::DefinitionPart),
            "call" => Some(Self::Call),
            "call_name" => Some(Self::CallName),
            "scoped_call" => Some(Self::ScopedCall),
            "reference" => Some(Self::Reference),
            "comment" => Some(Self::Comment),
            "documentation" => Some(Self::Documentation),
            "string" => Some(Self::StringLiteral),
            "test_attribute" => Some(Self::TestAttribute),
            _ => None,
        }
    }

    pub(crate) const fn fact_kind(self) -> SyntaxFactKind {
        match self {
            Self::Root => SyntaxFactKind::Root,
            Self::Module => SyntaxFactKind::Module,
            Self::Declaration => SyntaxFactKind::Declaration,
            Self::Signature
            | Self::Expression
            | Self::ScopeTrait
            | Self::ScopeType
            | Self::TestAttribute => SyntaxFactKind::Signature,
            Self::Import => SyntaxFactKind::Import,
            Self::Scope => SyntaxFactKind::Scope,
            Self::Definition
            | Self::DefinitionPart
            | Self::Call
            | Self::CallName
            | Self::ScopedCall
            | Self::Reference => SyntaxFactKind::Occurrence,
            Self::Comment | Self::Documentation => SyntaxFactKind::Comment,
            Self::StringLiteral => SyntaxFactKind::StringLiteral,
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Module => "module",
            Self::Declaration => "declaration",
            Self::Signature => "signature",
            Self::Expression => "expression",
            Self::Import => "import",
            Self::Scope => "scope",
            Self::ScopeTrait => "scope_trait",
            Self::ScopeType => "scope_type",
            Self::Definition => "definition",
            Self::DefinitionPart => "definition_part",
            Self::Call => "call",
            Self::CallName => "call_name",
            Self::ScopedCall => "scoped_call",
            Self::Reference => "reference",
            Self::Comment => "comment",
            Self::Documentation => "documentation",
            Self::StringLiteral => "string",
            Self::TestAttribute => "test_attribute",
        }
    }

    pub(crate) const fn container_rank(self) -> Option<u8> {
        match self {
            Self::Root => Some(0),
            Self::Module => Some(1),
            Self::Scope => Some(2),
            Self::Declaration => Some(3),
            _ => None,
        }
    }

    const fn retention_rank(self) -> u8 {
        match self {
            Self::Root => 0,
            Self::Module => 1,
            Self::Declaration | Self::Definition | Self::DefinitionPart => 2,
            Self::Signature | Self::Scope | Self::ScopeTrait | Self::ScopeType => 3,
            Self::TestAttribute => 4,
            Self::Import => 5,
            Self::Documentation => 6,
            Self::Call | Self::ScopedCall => 7,
            // A retained terminal name is safe only when its containing call
            // survived the same bounded extraction.
            Self::CallName | Self::Reference | Self::Expression => 8,
            Self::Comment => 9,
            Self::StringLiteral => 10,
        }
    }

    const fn belongs_to_identity_closure(self) -> bool {
        matches!(
            self,
            Self::Root
                | Self::Module
                | Self::Declaration
                | Self::Signature
                | Self::Scope
                | Self::ScopeTrait
                | Self::ScopeType
                | Self::Definition
                | Self::DefinitionPart
                | Self::TestAttribute
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryLimit {
    Match,
    Capture,
    Fact,
    CursorMatch,
    HtmlClosingTags,
}

/// Private evidence of the intrinsic identity-query work ceiling, not a sink quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntrinsicIdentityMatchLimit {
    maximum: usize,
}

impl IntrinsicIdentityMatchLimit {
    pub(crate) const fn limit(self) -> usize {
        self.maximum
    }

    pub(crate) const fn observed(self) -> usize {
        self.maximum.saturating_add(1)
    }

    pub(crate) fn error(self) -> AdapterError {
        identity_scan_limit(QueryLimit::Match, self.maximum, 0)
    }

    pub(crate) fn matches_error(self, error: &AdapterError) -> bool {
        matches!(error, AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::Records, observed, limit,
        }) if *observed == self.observed() && *limit == self.limit())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueryCandidate {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) role: StructuralRole,
    pub(crate) syntax: &'static str,
    pub(crate) required: bool,
    // Native nesting disambiguates containers with identical byte ranges.
    pub(crate) native_depth: usize,
}

impl QueryCandidate {
    pub(crate) fn retention_rank(self) -> (u8, usize, usize, StructuralRole, &'static str, usize) {
        // Argument shape is useful only with complete call context. Under bounded
        // extraction, retain actual reads before these supplementary prefixes.
        let rank = if self.role == StructuralRole::Expression
            && matches!(
                self.syntax,
                "groovy.argument_positional_prefix"
                    | "groovy.argument_named_prefix"
                    | "groovy.argument_spread_prefix"
                    | "groovy.argument_closure_prefix"
                    | "groovy.value_read"
                    | "groovy.value_write"
            ) {
            9
        } else {
            self.role.retention_rank()
        };
        (
            rank,
            self.start,
            self.end,
            self.role,
            self.syntax,
            self.native_depth,
        )
    }

    pub(crate) fn selection_rank(
        self,
    ) -> (u8, u8, usize, usize, StructuralRole, &'static str, usize) {
        let (role, start, end, structural_role, syntax, native_depth) = self.retention_rank();
        (
            u8::from(!self.required),
            role,
            start,
            end,
            structural_role,
            syntax,
            native_depth,
        )
    }

    pub(crate) fn same_fact(self, other: Self) -> bool {
        self.start == other.start
            && self.end == other.end
            && self.role == other.role
            && self.syntax == other.syntax
            && self.native_depth == other.native_depth
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetainedCandidate(QueryCandidate);

impl RetainedCandidate {
    fn rank(self) -> (u8, usize, usize, StructuralRole, &'static str, usize) {
        self.0.retention_rank()
    }
}

impl Ord for RetainedCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for RetainedCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) struct QueryExtraction {
    pub(crate) candidates: Vec<QueryCandidate>,
    pub(crate) limit: Option<QueryLimit>,
    pub(crate) fact_limit: usize,
}

#[derive(Clone, Copy)]
struct QueryInput<'a> {
    family: GrammarFamily,
    tree: &'a tree_sitter::Tree,
    source: &'a [u8],
    cancellation: &'a Cancellation,
    normalize_calls: bool,
}

#[derive(Clone, Copy)]
struct QueryScanLimits {
    matches: usize,
    captures: usize,
    body_nodes: usize,
}

pub(crate) struct QueryPack {
    native_family: GrammarFamily,
    // Optional query work may stop proportionally to the caller's output
    // budget. Identity patterns stay separate so that stopping optional work
    // can never strand a retained declaration without its defining evidence.
    identity_query: Query,
    optional_query: Query,
    roles_by_capture: Vec<StructuralRole>,
}

impl QueryPack {
    fn compile(family: GrammarFamily, source: &str) -> Result<Self, GrammarFamily> {
        Self::compile_native(family, family, source)
    }

    fn compile_native(
        family: GrammarFamily,
        native_family: GrammarFamily,
        source: &str,
    ) -> Result<Self, GrammarFamily> {
        let language = language_for(native_family);
        let mut identity_query = Query::new(&language, source).map_err(|_| family)?;
        let mut optional_query = Query::new(&language, source).map_err(|_| family)?;
        let mut expected = EXPECTED_CAPTURES.to_vec();
        if family == GrammarFamily::Slang {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "expression",
                "module",
                "root",
                "scope",
                "signature",
            ];
        }
        if matches!(
            family,
            GrammarFamily::Dql
                | GrammarFamily::NTriples
                | GrammarFamily::NQuads
                | GrammarFamily::NQuadsDgraph
        ) {
            expected = vec!["comment", "expression", "module", "root", "string"];
        }
        if family == GrammarFamily::Sparql {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root" | "module" | "declaration" | "definition" | "scope"
                )
            });
        }
        if family == GrammarFamily::N3 {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root" | "module" | "declaration" | "definition" | "scope"
                )
            });
        }
        if family == GrammarFamily::Trig {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root" | "module" | "signature" | "declaration" | "definition"
                )
            });
        }
        if family == GrammarFamily::Turtle {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root" | "module" | "declaration" | "definition" | "signature"
                )
            });
        }
        if family == GrammarFamily::TypeSpec {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root" | "module" | "declaration" | "definition" | "expression" | "comment"
                )
            });
            expected.push("expression");
            expected.sort_unstable();
            expected.dedup();
        }
        if family == GrammarFamily::Idris {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
        }

        if family == GrammarFamily::Sed {
            expected.retain(|name| {
                matches!(
                    *name,
                    "root"
                        | "module"
                        | "declaration"
                        | "definition"
                        | "reference"
                        | "signature"
                        | "comment"
                        | "string"
                )
            });
        }
        if matches!(family, GrammarFamily::Wolfram | GrammarFamily::Lean) {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
        }
        if native_family == GrammarFamily::JavaScript
            && matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::TypeScript
            )
        {
            expected.push("expression");
        }
        if family == GrammarFamily::Graphql {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
        }
        if family == GrammarFamily::Elixir {
            expected
                .retain(|name| !matches!(*name, "call" | "reference" | "import" | "documentation"));
        }
        if family == GrammarFamily::Capnp {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
        }
        if matches!(family, GrammarFamily::Scala | GrammarFamily::PowerShell) {
            expected.push("expression");
        }
        if family == GrammarFamily::Coq {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
        }
        if matches!(family, GrammarFamily::Ocaml | GrammarFamily::OcamlInterface) {
            expected.retain(|name| *name != "import");
            if family == GrammarFamily::OcamlInterface {
                expected.retain(|name| !matches!(*name, "call" | "reference"));
            }
            expected.push("expression");
        }
        if matches!(family, GrammarFamily::CobolFixed | GrammarFamily::CobolFree) {
            expected.retain(|name| !matches!(*name, "call" | "module" | "documentation"));
        }
        if family == GrammarFamily::Perl {
            expected.retain(|name| !matches!(*name, "call" | "import"));
        }
        if family == GrammarFamily::Fortran {
            expected.retain(|name| *name != "documentation");
            expected.push("expression");
        }
        if matches!(
            family,
            GrammarFamily::PlSql
                | GrammarFamily::Sas
                | GrammarFamily::Pascal
                | GrammarFamily::Clojure
                | GrammarFamily::Racket
                | GrammarFamily::CommonLisp
                | GrammarFamily::Scheme
                | GrammarFamily::Glsl
                | GrammarFamily::Hlsl
        ) {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Apex {
            expected.retain(|name| *name != "import");
            expected.push("expression");
        }
        if family == GrammarFamily::Protobuf {
            expected.retain(|name| !matches!(*name, "call" | "documentation"));
            expected.push("expression");
        }

        if family == GrammarFamily::Thrift {
            expected.retain(|name| !matches!(*name, "call" | "documentation"));
        }

        if family == GrammarFamily::Wesl {
            expected
                .retain(|name| !matches!(*name, "call" | "documentation" | "import" | "string"));
            expected.push("expression");
        }
        if family == GrammarFamily::Wgsl {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "comment" | "documentation" | "import" | "string"
                )
            });
            expected.push("expression");
        }
        if family == GrammarFamily::Assembly {
            expected
                .retain(|name| !matches!(*name, "call" | "import" | "documentation" | "reference"));
            expected.push("expression");
        }
        if matches!(
            family,
            GrammarFamily::FSharp | GrammarFamily::FSharpSignature
        ) {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "comment" | "documentation" | "reference" | "string"
                )
            });
            if family == GrammarFamily::FSharp {
                expected.extend(["call", "expression", "reference"]);
                expected.sort_unstable();
            } else {
                expected.push("expression");
                expected.sort_unstable();
            }
        }
        if family == GrammarFamily::Matlab || family.is_classic_basic() {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
        }
        if family.is_classic_basic() {
            expected.push("expression");
        }
        if family == GrammarFamily::JsonSchema {
            expected
                .retain(|name| !matches!(*name, "call" | "import" | "comment" | "documentation"));
            expected.push("expression");
        }
        if family.is_json() || matches!(family, GrammarFamily::Toml | GrammarFamily::Ron) {
            expected.retain(|name| !matches!(*name, "call" | "reference" | "signature" | "import"));
        }
        if family == GrammarFamily::Gyp {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "module",
                "root",
                "signature",
            ];
        }
        if matches!(
            family,
            GrammarFamily::VbNet | GrammarFamily::ActionScript | GrammarFamily::Hack
        ) {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "module",
                "root",
                "scope",
                "signature",
            ];
        }
        if family == GrammarFamily::Abap {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "expression",
                "module",
                "reference",
                "root",
                "scope",
                "signature",
            ];
        }
        if family == GrammarFamily::Llvm {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "expression",
                "module",
                "root",
                "signature",
            ];
        }
        if matches!(family, GrammarFamily::Starlark | GrammarFamily::Jsonnet) {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "expression",
                "module",
                "reference",
                "root",
                "scope",
                "signature",
                "string",
            ];
        }
        if family == GrammarFamily::Vento {
            expected = vec![
                "comment",
                "declaration",
                "definition",
                "module",
                "reference",
                "root",
                "scope",
                "signature",
            ];
        }
        if matches!(family, GrammarFamily::Liquid | GrammarFamily::Handlebars) {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
        }
        if family == GrammarFamily::Erb {
            expected = vec!["comment", "expression", "module", "root", "string"];
        }
        if family == GrammarFamily::Nushell {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Handlebars {
            expected.retain(|name| *name != "signature");
        }
        if family == GrammarFamily::Pug {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "reference" | "scope" | "documentation"
                )
            });
        }
        if family == GrammarFamily::Yaml {
            expected.retain(|name| !matches!(*name, "call" | "import"));
        }
        if family == GrammarFamily::Xml {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
        }
        if matches!(
            family,
            GrammarFamily::Eiffel | GrammarFamily::Verilog | GrammarFamily::SystemVerilog
        ) {
            expected.retain(|name| !matches!(*name, "import" | "scope" | "documentation"));
        }
        if matches!(
            family,
            GrammarFamily::CMake | GrammarFamily::Julia | GrammarFamily::V
        ) {
            expected.retain(|name| !matches!(*name, "scope" | "documentation"));
        }
        if family == GrammarFamily::CMake {
            expected.push("expression");
        }
        if family == GrammarFamily::Vhdl {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
        }
        if matches!(family, GrammarFamily::Cue | GrammarFamily::Hcl) {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "reference" | "documentation" | "signature"
                )
            });
            expected.push("expression");
        }
        if matches!(
            family,
            GrammarFamily::Pony | GrammarFamily::Crystal | GrammarFamily::Zig | GrammarFamily::D
        ) {
            expected
                .retain(|name| !matches!(*name, "call" | "import" | "reference" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Qml {
            expected.retain(|name| !matches!(*name, "reference" | "import" | "documentation"));
            expected.push("expression");
        }
        if matches!(
            family,
            GrammarFamily::Coffeescript
                | GrammarFamily::Gdscript
                | GrammarFamily::Chapel
                | GrammarFamily::Q
                | GrammarFamily::Qsharp
                | GrammarFamily::StandardMl
                | GrammarFamily::Wat
                | GrammarFamily::Mojo
                | GrammarFamily::Haxe
                | GrammarFamily::Modelica
                | GrammarFamily::Ring
                | GrammarFamily::Hare
        ) {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Dockerfile {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "documentation" | "module" | "scope" | "string"
                )
            });
        }
        if family == GrammarFamily::Meson {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "documentation" | "module" | "scope"
                )
            });
        }
        if family == GrammarFamily::Wat {
            expected.retain(|name| *name != "module");
        }
        if family == GrammarFamily::Ada {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Fish {
            expected
                .retain(|name| !matches!(*name, "call" | "import" | "reference" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Nim {
            expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            expected.push("expression");
        }
        if family == GrammarFamily::Dtd {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "scope" | "declaration" | "definition"
                )
            });
        }
        if family == GrammarFamily::Html {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
        }
        if matches!(family, GrammarFamily::Astro | GrammarFamily::Svelte) {
            expected.retain(|name| !matches!(*name, "call" | "import" | "reference" | "scope"));
        }
        if family == GrammarFamily::Markdown {
            expected.retain(|name| {
                !matches!(
                    *name,
                    "call" | "import" | "reference" | "scope" | "comment" | "documentation"
                )
            });
        }
        if family == GrammarFamily::Sql {
            expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
            expected.push("expression");
        }
        if matches!(
            family,
            GrammarFamily::Lua
                | GrammarFamily::Ruby
                | GrammarFamily::Bash
                | GrammarFamily::R
                | GrammarFamily::PowerShell
                | GrammarFamily::Nix
        ) {
            // Runtime module-loading calls are not grammar import statements.
            expected.retain(|name| *name != "import");
        }
        if family == GrammarFamily::Css {
            expected.retain(|name| !matches!(*name, "call" | "reference" | "signature"));
            expected.push("scope_type");
        }
        if family == GrammarFamily::Rust {
            expected.extend(RUST_SPECIAL_CAPTURES);
            expected.sort_unstable();
        } else {
            if family == GrammarFamily::Swift {
                expected.extend(["scope_trait", "scope_type"]);
            }
            if matches!(family, GrammarFamily::TypeScript | GrammarFamily::Python) {
                expected.push("scope_type");
            }
            if family == GrammarFamily::ObjectiveC {
                expected.extend(["definition_part", "scope_trait", "scope_type"]);
            }
            if family == GrammarFamily::Nix {
                expected.extend(["definition_part", "expression"]);
            }
            if matches!(
                family,
                GrammarFamily::Perl | GrammarFamily::Groovy | GrammarFamily::Python
            ) {
                expected.push("expression");
            }
            if supports_terminal_call_name(family) {
                expected.push(TERMINAL_CALL_NAME_CAPTURE);
            }
            if supports_test_attribute(family) {
                expected.push("test_attribute");
            }
            expected.sort_unstable();
        }
        let mut observed = identity_query.capture_names().to_vec();
        observed.sort_unstable();
        if observed != expected {
            return Err(family);
        }
        let roles_by_capture = identity_query
            .capture_names()
            .iter()
            .map(|name| StructuralRole::from_capture_name(name).ok_or(family))
            .collect::<Result<Vec<_>, _>>()?;
        for pattern in 0..identity_query.pattern_count() {
            // These source proofs certify only selected names. Both scans visit
            // references; mandatory retention admits only native-certified uses.
            let has_source_certified_reference = matches!(
                family,
                GrammarFamily::JavaScript
                    | GrammarFamily::TypeScript
                    | GrammarFamily::CMake
                    | GrammarFamily::Nix
                    | GrammarFamily::Ruby
                    | GrammarFamily::Eiffel
                    | GrammarFamily::Cpp
                    | GrammarFamily::Cuda
                    | GrammarFamily::Bash
                    | GrammarFamily::Php
                    | GrammarFamily::Liquid
                    | GrammarFamily::Handlebars
            ) && identity_query
                .capture_quantifiers(pattern)
                .iter()
                .zip(&roles_by_capture)
                .any(|(quantifier, role)| {
                    *quantifier != CaptureQuantifier::Zero && *role == StructuralRole::Reference
                });
            // Call captures also supply required callback witnesses in ECMAScript.
            let has_source_certified_call = matches!(
                family,
                GrammarFamily::Python
                    | GrammarFamily::Php
                    | GrammarFamily::JavaScript
                    | GrammarFamily::TypeScript
            ) && identity_query
                .capture_quantifiers(pattern)
                .iter()
                .zip(&roles_by_capture)
                .any(|(quantifier, role)| {
                    *quantifier != CaptureQuantifier::Zero && *role == StructuralRole::Call
                });
            let has_identity_capture = identity_query
                .capture_quantifiers(pattern)
                .iter()
                .zip(&roles_by_capture)
                .any(|(quantifier, role)| {
                    *quantifier != CaptureQuantifier::Zero
                        && (role.belongs_to_identity_closure()
                            || (family == GrammarFamily::Abap
                                && matches!(role, StructuralRole::Expression | StructuralRole::Reference))
                            || (matches!(family, GrammarFamily::CMake | GrammarFamily::Dql | GrammarFamily::NTriples | GrammarFamily::NQuads | GrammarFamily::NQuadsDgraph)
                                && *role == StructuralRole::Expression)
                            // Source-certified references remain mandatory even when
                            // their native pattern has no declaration capture.
                            || (matches!(family, GrammarFamily::Dockerfile | GrammarFamily::Sed | GrammarFamily::Idris)
                                && *role == StructuralRole::Reference))
                });
            if has_identity_capture {
                optional_query.disable_pattern(pattern);
            } else if !has_source_certified_reference && !has_source_certified_call {
                identity_query.disable_pattern(pattern);
            }
        }
        let pack = Self {
            native_family,
            identity_query,
            optional_query,
            roles_by_capture,
        };
        if (0..u32::try_from(pack.roles_by_capture.len()).map_err(|_| family)?)
            .any(|capture| pack.role_for_capture(capture).is_none())
        {
            return Err(family);
        }
        Ok(pack)
    }

    pub(crate) fn role_for_capture(&self, capture: u32) -> Option<StructuralRole> {
        usize::try_from(capture)
            .ok()
            .and_then(|index| self.roles_by_capture.get(index))
            .copied()
    }

    pub(crate) fn extract(
        &self,
        family: GrammarFamily,
        tree: &tree_sitter::Tree,
        source: &[u8],
        max_nodes: usize,
        max_facts: usize,
        cancellation: &Cancellation,
    ) -> Result<QueryExtraction, AdapterError> {
        self.extract_with_identity_limit(
            family,
            tree,
            source,
            max_nodes,
            max_facts,
            cancellation,
            None,
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the native query inputs and private failure witness are distinct"
    )]
    pub(crate) fn extract_with_identity_limit(
        &self,
        family: GrammarFamily,
        tree: &tree_sitter::Tree,
        source: &[u8],
        max_nodes: usize,
        max_facts: usize,
        cancellation: &Cancellation,
        identity_limit: Option<&mut Option<IntrinsicIdentityMatchLimit>>,
        identity_refusal: Option<&mut Option<IdentityRefusal>>,
    ) -> Result<QueryExtraction, AdapterError> {
        cancellation.check()?;
        let identity_limits = identity_scan_limits(max_nodes);
        let (mut identity_candidates, identity_enrichment_limit) = self
            .extract_identity_with_limit(
                family,
                tree,
                source,
                max_nodes,
                cancellation,
                identity_limit,
                identity_refusal,
            )?;

        let budgeted_matches = max_facts.saturating_mul(QUERY_MATCHES_PER_RETAINED_FACT);
        let budgeted_captures = max_facts.saturating_mul(QUERY_CAPTURES_PER_RETAINED_FACT);
        let optional_max_matches = identity_limits.matches.min(budgeted_matches);
        let optional_max_captures = identity_limits.captures.min(budgeted_captures);
        if optional_max_matches == 0 || optional_max_captures == 0 || max_facts == 0 {
            return Ok(QueryExtraction {
                candidates: identity_candidates,
                limit: Some(QueryLimit::Fact),
                fact_limit: max_facts,
            });
        }

        let mut candidates = BinaryHeap::new();
        candidates
            .try_reserve(max_facts.min(4096))
            .map_err(|_| AdapterError::Sink(SinkError::AllocationFailed))?;
        let mut fact_limit_reached = false;
        let mut limit = self.scan_query(
            &self.optional_query,
            QueryInput {
                family,
                tree,
                source,
                cancellation,
                normalize_calls: true,
            },
            QueryScanLimits {
                matches: optional_max_matches,
                captures: optional_max_captures,
                body_nodes: max_nodes,
            },
            |candidate| {
                let candidate = RetainedCandidate(candidate);
                if candidates.len() < max_facts {
                    if candidates.len() == candidates.capacity() {
                        candidates
                            .try_reserve(1)
                            .map_err(|_| AdapterError::Sink(SinkError::AllocationFailed))?;
                    }
                    candidates.push(candidate);
                    return Ok(());
                }

                fact_limit_reached = true;
                // Continue the bounded optional query after capacity is reached
                // so late imports or documentation can replace lower-value
                // calls and references.
                let mut worst = candidates
                    .peek_mut()
                    .expect("a nonzero full fact heap has a worst candidate");
                if candidate < *worst {
                    *worst = candidate;
                }
                Ok(())
            },
        )?;
        limit = limit.or(identity_enrichment_limit);
        if limit.is_none() && fact_limit_reached {
            limit = Some(QueryLimit::Fact);
        }
        identity_candidates
            .try_reserve(candidates.len())
            .map_err(|_| AdapterError::Sink(SinkError::AllocationFailed))?;
        identity_candidates.extend(candidates.into_iter().map(|candidate| candidate.0));
        Ok(QueryExtraction {
            candidates: identity_candidates,
            limit,
            fact_limit: max_facts,
        })
    }

    pub(crate) fn extract_identity(
        &self,
        family: GrammarFamily,
        tree: &tree_sitter::Tree,
        source: &[u8],
        max_nodes: usize,
        cancellation: &Cancellation,
    ) -> Result<Vec<QueryCandidate>, AdapterError> {
        let (candidates, limit) = self.extract_identity_with_limit(
            family,
            tree,
            source,
            max_nodes,
            cancellation,
            None,
            None,
        )?;
        // This vector-only API cannot communicate incomplete enrichment.
        if let Some(limit) = limit {
            let limits = identity_scan_limits(max_nodes);
            return Err(identity_scan_limit(limit, limits.matches, limits.captures));
        }
        Ok(candidates)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "legacy and current native refusal witnesses remain distinct"
    )]
    fn extract_identity_with_limit(
        &self,
        family: GrammarFamily,
        tree: &tree_sitter::Tree,
        source: &[u8],
        max_nodes: usize,
        cancellation: &Cancellation,
        identity_limit: Option<&mut Option<IntrinsicIdentityMatchLimit>>,
        identity_refusal: Option<&mut Option<IdentityRefusal>>,
    ) -> Result<(Vec<QueryCandidate>, Option<QueryLimit>), AdapterError> {
        cancellation.check()?;
        let limits = identity_scan_limits(max_nodes);
        let mut candidates = Vec::new();
        let mut refusal = None;
        let mut candidate_refusal = None;
        let scan = self.scan_query_with_refusal(
            &self.identity_query,
            QueryInput {
                family,
                tree,
                source,
                cancellation,
                normalize_calls: false,
            },
            limits,
            |mut candidate| {
                if crate::ecmascript_identifier_effects::required_reference(candidate)
                    || (candidate.required
                        && candidate.role == StructuralRole::Reference
                        && crate::ecmascript_value_loads::labels(candidate.syntax).is_some())
                    || (family == GrammarFamily::Css
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "css.named_family_descriptor" | "css.named_family_use"
                        ))
                    || (family == GrammarFamily::TypeScript
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "typescript.identifier")
                    || (family == GrammarFamily::Dockerfile
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "dockerfile.copy_from")
                    || (family == GrammarFamily::Meson
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "meson.adjacent_iterable")
                    || (family == GrammarFamily::Lean
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "lean.formal_body")
                    || (family == GrammarFamily::Bash
                        && candidate.required
                        && candidate.role == StructuralRole::Call
                        && candidate.syntax == "bash.direct_wrapper_call")
                    || (family == GrammarFamily::Bash
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "bash.module_reference"
                                | "bash.unproven_module_reference"
                                | "bash.pipeline_module_read"
                                | "bash.assignment_write"
                                | "bash.default_parameter_read"
                                | "bash.pipeline_input_write"
                                | "bash.pipeline_input_read"
                                | "bash.pipeline_input_reference"
                                | "bash.pipeline_assignment_read"
                                | "bash.pipeline_assignment_reference"
                        ))
                    || (family == GrammarFamily::Html
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "html.closing_tag")
                    || (family == GrammarFamily::Starlark
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(candidate.syntax, "starlark.module" | "starlark.local"))
                    || (family == GrammarFamily::Jsonnet
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(candidate.syntax, "jsonnet.module" | "jsonnet.local"))
                    || candidate.role.belongs_to_identity_closure()
                    || (family == GrammarFamily::Abap
                        && candidate.required
                        && matches!(
                            (candidate.role, candidate.syntax),
                            (StructuralRole::Expression, "abap.class_implementation_name")
                                | (StructuralRole::Reference, "abap.method_implementation_name")
                        ))
                    || (family == GrammarFamily::CMake
                        && candidate.required
                        && (candidate.role == StructuralRole::Expression
                            || (candidate.role == StructuralRole::Reference
                                && candidate.syntax == "cmake.normal_variable")))
                    || (matches!(
                        family,
                        GrammarFamily::NTriples
                            | GrammarFamily::NQuads
                            | GrammarFamily::NQuadsDgraph
                            | GrammarFamily::Dql
                    ) && candidate.required
                        && candidate.role == StructuralRole::Expression)
                    || (family == GrammarFamily::Nix
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "nix.identifier")
                    || (family == GrammarFamily::Eiffel
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "eiffel.identifier")
                    || (family == GrammarFamily::Idris
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "idris.own_body_global" | "idris.unproved_name"
                        ))
                    || (family == GrammarFamily::Sed
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "sed.written_branch" | "sed.unproved_branch"
                        ))
                    || (family == GrammarFamily::JavaScript
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "javascript.method_var" | "javascript.default_class_export"
                        ))
                    || (family == GrammarFamily::TypeScript
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "typescript.const_value"
                                | "typescript.computed_unique_symbol_key"
                                | "typescript.computed_source_key"
                        ))
                    || (family == GrammarFamily::JavaScript
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "javascript.const_receiver")
                    || (family == GrammarFamily::Python
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "python.module_read"
                                | "python.module_context_read"
                                | "python.module_context_write"
                                | "python.module_function"
                                | "python.module_callable_read"
                                | "python.module_callable_value_read"
                                | "python.local_read"
                                | "python.local_value_read"
                                | "python.captured_local_read"
                                | "python.captured_local_value_read"
                                | "python.import_annotation_read"
                                | "python.import_annotation_value_read"
                                | "python.from_import_read"
                                | "python.from_import_value_read"
                                | "python.receiver_field_reference"
                                | "python.receiver_field_read"
                                | "python.receiver_field_write"
                                | "python.receiver_field_initial_write"
                        ))
                    || (family == GrammarFamily::Python
                        && candidate.required
                        && candidate.role == StructuralRole::Call
                        && matches!(
                            candidate.syntax,
                            "python.call"
                                | "python.local_call_unavailable"
                                | "python.written_class_method"
                                | "python.from_import_call"
                        ))
                    || (family == GrammarFamily::Glsl
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "glsl.formal_value" | "glsl.direct_file_function"
                        ))
                    || (family == GrammarFamily::Hlsl
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "hlsl.formal_binding" | "hlsl.formal_value"
                        ))
                    || (family == GrammarFamily::StandardMl
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "sml.own_function_call" | "sml.standalone_formal_read"
                        ))
                    || (family == GrammarFamily::Wolfram
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "wolfram.formal_argument")
                    || (family == GrammarFamily::Q
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "q.formal")
                    || (family == GrammarFamily::Qsharp
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "qsharp.formal_argument")
                    || (family == GrammarFamily::Mojo
                        && candidate.required
                        && matches!(
                            candidate.role,
                            StructuralRole::Reference | StructuralRole::Call
                        )
                        && matches!(
                            candidate.syntax,
                            "mojo.self_field_read" | "mojo.self_method_call"
                        ))
                    || (family == GrammarFamily::Php
                        && candidate.required
                        && matches!(
                            candidate.role,
                            StructuralRole::Reference | StructuralRole::Call
                        )
                        && matches!(
                            candidate.syntax,
                            "php.this_method" | "php.ordinary_formal" | "php.name" | "php.call"
                        ))
                    || (family == GrammarFamily::Go
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "go.call_formal"
                                | "go.direct_file_function"
                                | "go.function_value"
                                | "go.package_function_candidate"
                        ))
                    || (family == GrammarFamily::Chapel
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "chapel.formal_initializer" | "chapel.typed_local_call"
                        ))
                    || (family == GrammarFamily::Java
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "java.local_receiver")
                    || (family == GrammarFamily::PowerShell
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "powershell.formal_value")
                    || (family == GrammarFamily::CSharp
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "csharp.formal_receiver")
                    || (matches!(family, GrammarFamily::Cpp | GrammarFamily::Cuda)
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(candidate.syntax, "cpp.identifier" | "cuda.identifier"))
                    || (family == GrammarFamily::Cpp
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "cpp.const_formal_receiver")
                    || (family == GrammarFamily::Scala
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "scala.ordinary_formal")
                    || (family == GrammarFamily::Ocaml
                        && candidate.required
                        && matches!(
                            candidate.role,
                            StructuralRole::Reference | StructuralRole::Call
                        )
                        && matches!(
                            candidate.syntax,
                            "ocaml.match_formal" | "ocaml.direct_file_call"
                        ))
                    || (family == GrammarFamily::Ruby
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "ruby.lexical_receiver")
                    || (family == GrammarFamily::Ruby
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "ruby.formal_receiver")
                    || (family == GrammarFamily::Gyp
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "gyp.source_path")
                    || (family == GrammarFamily::Vento
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "vento.filter_name")
                    || (family == GrammarFamily::C
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "c.formal_value"
                                | "c.formal_return"
                                | "c.written_variable"
                                | "c.local_address"
                        ))
                    || (family == GrammarFamily::Hare
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && matches!(
                            candidate.syntax,
                            "hare.direct_file_function" | "hare.unresolved_call"
                        ))
                    || (family == GrammarFamily::Scheme
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "scheme.direct_file_call")
                    || (family == GrammarFamily::Ring
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "ring.parameter_read")
                    || (family == GrammarFamily::Coq
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "coq.written_reference")
                    || (family == GrammarFamily::Haxe
                        && candidate.required
                        && candidate.role == StructuralRole::Reference
                        && candidate.syntax == "haxe.local_read")
                {
                    // Runtime preserves declaration scopes and TypeScript formal
                    // owners after deduplication. C's
                    // source-certified lexical scopes must also survive without
                    // a declaration, matching the artifact's required partition.
                    // Data scalar siblings are needed to count array positions,
                    // even when they contain no named declaration themselves.
                    candidate.required = candidate.role != StructuralRole::Scope
                        || (matches!(family, GrammarFamily::Cpp | GrammarFamily::Cuda)
                            && candidate.required
                            && matches!(candidate.syntax, "cpp.block" | "cuda.block"))
                        || (family == GrammarFamily::C
                            && candidate.required
                            && matches!(candidate.syntax, "c.block" | "c.for"))
                        || (family == GrammarFamily::Bash
                            && candidate.required
                            && candidate.syntax == "bash.direct_wrapper_body")
                        || (family == GrammarFamily::Php && candidate.required)
                        || matches!(
                            family,
                            GrammarFamily::Json
                                | GrammarFamily::Jsonc
                                | GrammarFamily::Toml
                                | GrammarFamily::Ron
                                | GrammarFamily::Yaml
                                | GrammarFamily::FSharp
                        );
                    if candidates.len() >= limits.captures {
                        let event = IdentityRefusal::candidates(candidates.len(), limits.captures);
                        candidate_refusal = Some(event);
                        return Err(event.error());
                    }
                    push_candidate_fallible(&mut candidates, candidate, limits.captures)?;
                }
                Ok(())
            },
            Some(&mut refusal),
        );
        let limit = match scan {
            Ok(limit) => limit,
            Err(error) => {
                if let Some(event) = candidate_refusal
                    && event.matches_error(&error)
                    && limits.captures == HARD_MAX_QUERY_CAPTURES
                    && let Some(witness) = identity_refusal
                {
                    *witness = Some(event);
                }
                return Err(error);
            }
        };
        if let Some(event) = refusal {
            if limits.captures == HARD_MAX_QUERY_CAPTURES
                && limits.body_nodes == usize::MAX
                && let Some(witness) = identity_refusal
            {
                *witness = Some(event);
            }
            return Err(event.error());
        }
        if limit == Some(QueryLimit::HtmlClosingTags) {
            // The atomic proof withheld only the new carriers. Host identity
            // extraction completed; the caller must retain bounded coverage.
            return Ok((candidates, limit));
        }
        if let Some(limit) = limit {
            if limit == QueryLimit::Match
                && limits.matches == HARD_MAX_QUERY_MATCHES
                && let Some(witness) = identity_limit
            {
                // Only this native branch can certify the intrinsic ceiling.
                // Caller node quotas, captures and sink limits are not equivalent.
                *witness = Some(IntrinsicIdentityMatchLimit {
                    maximum: limits.matches,
                });
            }
            return Err(identity_scan_limit(limit, limits.matches, limits.captures));
        }
        Ok((candidates, None))
    }

    fn scan_query(
        &self,
        query: &Query,
        input: QueryInput<'_>,
        limits: QueryScanLimits,
        retain: impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<Option<QueryLimit>, AdapterError> {
        self.scan_query_with_refusal(query, input, limits, retain, None)
    }

    fn scan_query_with_refusal(
        &self,
        query: &Query,
        input: QueryInput<'_>,
        limits: QueryScanLimits,
        mut retain: impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
        witness: Option<&mut Option<IdentityRefusal>>,
    ) -> Result<Option<QueryLimit>, AdapterError> {
        let mut match_count = 0usize;
        let mut capture_count = 0usize;
        let mut native_matches = 0usize;
        let mut native_captures = 0usize;
        let mut refusal = None;
        let mut vba_calls = vba_calls::Calls::default();
        let turtle_context = if matches!(input.family, GrammarFamily::Turtle | GrammarFamily::Trig)
        {
            let context = if input.family == GrammarFamily::Trig {
                turtle::Context::new_trig(
                    input.tree.root_node(),
                    input.source,
                    input.cancellation,
                    limits.body_nodes.min(HARD_MAX_QUERY_CAPTURES),
                )?
            } else {
                turtle::Context::new(
                    input.tree.root_node(),
                    input.source,
                    input.cancellation,
                    limits.body_nodes.min(HARD_MAX_QUERY_CAPTURES),
                )?
            };
            let Some(context) = context else {
                return Ok(Some(QueryLimit::Capture));
            };
            Some(context)
        } else {
            None
        };
        let typespec_context = if input.family == GrammarFamily::TypeSpec {
            Some(typespec::Context::new(
                input.tree.root_node(),
                input.source,
                input.cancellation,
            )?)
        } else {
            None
        };
        if input.normalize_calls && input.family.is_classic_basic() {
            let limit = vba_calls.discover(
                input,
                limits,
                &mut match_count,
                &mut capture_count,
                &mut retain,
            )?;
            if limit.is_some() {
                return Ok(limit);
            }
        }
        let scala_package_prefix_end = if input.family == GrammarFamily::Scala {
            scala::leading_package_end(input.tree.root_node(), input.cancellation)?
        } else {
            None
        };
        let groovy_package = if input.family == GrammarFamily::Groovy {
            groovy::leading_package(input.tree.root_node(), input.cancellation)?
        } else {
            None
        };
        let mut cursor = QueryCursor::new();
        cursor.set_match_limit(QUERY_CURSOR_MATCH_LIMIT);
        let mut callback_cancelled = false;
        let mut progress = |_: &tree_sitter::QueryCursorState| {
            if input.cancellation.check().is_ok() {
                ControlFlow::Continue(())
            } else {
                callback_cancelled = true;
                ControlFlow::Break(())
            }
        };
        let options = QueryCursorOptions::new().progress_callback(&mut progress);
        let mut matches =
            cursor.matches_with_options(query, input.tree.root_node(), input.source, options);
        let mut limit = None;
        let c_dialect = match input.family {
            GrammarFamily::C => Some(c::PreprocessorDialect::C),
            GrammarFamily::Cpp | GrammarFamily::Cuda => Some(c::PreprocessorDialect::Cpp),
            _ => None,
        };
        let c_included_ranges = c_dialect.map(|_| input.tree.included_ranges());
        let complete_file_input = matches!(input.tree.included_ranges().as_slice(), [range]
            if range.start_byte == 0 && range.end_byte >= input.source.len());
        let mut typescript_module_syntax = None;
        let slang_context = if input.family == GrammarFamily::Slang {
            match slang::Context::new(
                input.tree.root_node(),
                input.source,
                complete_file_input,
                limits.body_nodes,
                input.cancellation,
            )? {
                Some(context) => Some(context),
                None => {
                    if let Some(witness) = witness {
                        *witness = Some(IdentityRefusal::helper(RefusalOrigin::SlangCaptures));
                    }
                    return Ok(Some(QueryLimit::Capture));
                }
            }
        } else {
            None
        };
        let llvm_context = if input.family == GrammarFamily::Llvm {
            match llvm::Context::new(
                input.tree.root_node(),
                input.source,
                complete_file_input,
                limits.body_nodes,
                input.cancellation,
            )? {
                Some(context) => Some(context),
                None => {
                    if let Some(witness) = witness {
                        *witness = Some(IdentityRefusal::helper(RefusalOrigin::LlvmCaptures));
                    }
                    return Ok(Some(QueryLimit::Capture));
                }
            }
        } else {
            None
        };
        let jsonnet_context = if input.family == GrammarFamily::Jsonnet {
            match jsonnet::Context::new(
                input.tree.root_node(),
                input.source,
                complete_file_input,
                limits.body_nodes,
                input.cancellation,
            )? {
                Some(context) => Some(context),
                None => {
                    if let Some(witness) = witness {
                        *witness = Some(IdentityRefusal::helper(RefusalOrigin::JsonnetCaptures));
                    }
                    return Ok(Some(QueryLimit::Capture));
                }
            }
        } else {
            None
        };
        let starlark_context = if input.family == GrammarFamily::Starlark {
            match starlark::Context::new(
                input.tree.root_node(),
                input.source,
                complete_file_input,
                limits.body_nodes,
                input.cancellation,
            )? {
                Some(context) => Some(context),
                None => {
                    if let Some(witness) = witness {
                        *witness = Some(IdentityRefusal::helper(RefusalOrigin::StarlarkCaptures));
                    }
                    return Ok(Some(QueryLimit::Capture));
                }
            }
        } else {
            None
        };
        let mut actionscript_captures = actionscript::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut q_captures = q::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut hack_captures = hack::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut gyp_captures =
            gyp::Captures::new(input.source, limits.captures.min(limits.body_nodes));
        let mut python_variables = python_variables::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut python_module_functions = crate::python_module_functions::Cache::new(
            input.source,
            limits
                .captures
                .min(limits.body_nodes)
                .saturating_mul(128)
                .min(HARD_MAX_QUERY_FACTS),
            complete_file_input,
        );
        let mut python_parameter_reads = python_parameters::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut php_ordinary = php_ordinary::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input
                && matches!(input.tree.included_ranges().as_slice(), [range]
                if range.end_byte > input.source.len()),
        );
        let mut php_this_calls = php_this_calls::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut go_calls = go_calls::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut go_formal_reads = go_formal_reads::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut nix_formal_reads = nix_formal_reads::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut cuda = cuda::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.captures.min(limits.body_nodes),
            complete_file_input && self.native_family == GrammarFamily::Cuda,
        );
        let mut cpp_const_formals = cpp_const_formals::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut powershell_formals = powershell_formals::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut csharp_formals = csharp_formals::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut scala_formals = scala_formals::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut ruby_bindings = ruby_bindings::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut ruby_formal_receivers = ruby_formal_receivers::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut c_variables = c_variables::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut c_formal_reads = c_formal_reads::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut java_local_receivers = java_local_receivers::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut java_parameter_reads = java_parameters::CaptureCache::new(
            input.source,
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut objective_c_parameters = objective_c::TypeParameterCaptures::default();
        let mut groovy_members = groovy::MemberKinds::default();
        let mut groovy_callables = groovy::CallableKinds::default();
        let mut groovy_calls = groovy::Calls::default();
        // Identity and optional queries have separate scans; RHS read indexing
        // belongs only to the optional scan that also normalizes call evidence.
        let mut fsharp_captures =
            fsharp::CaptureCache::new(limits.captures, input.normalize_calls, limits.body_nodes);
        let mut plsql_captures = plsql::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut sas_captures = sas::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut apex_captures =
            apex::CaptureCache::new(limits.captures.min(limits.body_nodes), limits.body_nodes);
        let mut pascal_captures = pascal::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut common_lisp_captures =
            common_lisp::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut scheme_captures = scheme::CaptureCache::new(limits.captures.min(limits.body_nodes))
            .with_complete_source(matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()));
        let mut assembly_captures = assembly::CaptureCache::new(
            limits.captures.min(limits.body_nodes),
            complete_file_input,
        );
        let mut glsl_captures = glsl::CaptureCache::new_with_source_frame(
            limits.captures.min(limits.body_nodes),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut hlsl_captures = hlsl::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut wgsl_captures = wgsl::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut xml_captures = xml::CaptureCache::new(
            input.tree.root_node(),
            limits.captures.min(limits.body_nodes),
        );
        let mut cmake_captures = cmake::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut coq_captures = coq::CaptureCache::new(
            input.tree.root_node(),
            limits.captures.min(limits.body_nodes),
        )
        .with_complete_context(matches!(input.tree.included_ranges().as_slice(), [range]
            if range.start_byte == 0 && range.end_byte >= input.source.len()));
        let mut julia_captures = julia::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut clojure_captures =
            clojure::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut racket_captures = racket::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut javascript_default_class_exports =
            javascript_default_class_exports::CaptureCache::new(
                input.source,
                input.tree.root_node(),
                limits.body_nodes,
                complete_file_input,
            );
        let mut javascript_method_vars = javascript_method_vars::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes,
            complete_file_input,
        );
        let mut typescript_const = typescript_const::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut typescript_computed_keys = typescript_computed_keys::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let local_constructors = if input.family == GrammarFamily::JavaScript
            && complete_file_input
            && input.source.windows(8).any(|w| w == b"function")
        {
            local_constructor::prove(
                input.tree.root_node(),
                input.source,
                limits.body_nodes,
                input.cancellation,
            )?
        } else {
            None
        };
        let mut javascript_const_receivers = javascript_const_receivers::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut typescript_shapes = ecmascript::type_shapes::Cache::new(limits.captures);
        let mut typescript_calls = typescript_calls::CaptureCache::new(
            input.source,
            limits.body_nodes,
            complete_file_input,
        );
        let mut c_calls = c_calls::CaptureCache::new(input.source, limits.body_nodes);
        let mut bash_calls =
            bash_calls::CaptureCache::new(input.source, limits.captures, complete_file_input);
        let mut bash_reads = bash::CaptureCache::new(input.source, limits.body_nodes);
        let mut html_closing_tags = html_closing_tags::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut bash_module_references = bash_module_references::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut haxe_captures = haxe::CaptureCache::new(
            input.source,
            limits.body_nodes,
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut dockerfile_captures = dockerfile::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut wolfram_captures = wolfram::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut idris_captures = idris::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut sed_captures = sed::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut lean_captures = lean::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut handlebars_captures = handlebars::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut liquid_captures = liquid::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut pug_captures = pug::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut coffeescript_captures = coffeescript::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut meson_captures = meson::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut gdscript_captures = gdscript::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut qml_captures = qml::CaptureCache::new(input.source, limits.body_nodes);
        let mut fortran_calls =
            fortran_calls::CaptureCache::new(input.source, limits.body_nodes.min(limits.captures));
        let mut hare_captures = hare::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut ring_captures = ring::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut chapel_captures = chapel::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            complete_file_input,
        );
        let mut sml_captures = sml_wat::CaptureCache::standalone_standard_basis(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut wat_captures = sml_wat::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
            true,
        );
        let mut qsharp_captures = qsharp::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(),[range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut mojo_captures = mojo::CaptureCache::new(
            input.source,
            limits.body_nodes.min(limits.captures),
            matches!(input.tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut modelica_captures = modelica::CaptureCache::new(input.source, limits.body_nodes);
        let mut json_schema_captures = json_schema::CaptureCache::new(
            input.source,
            limits.body_nodes,
            input.cancellation,
            matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()),
        );
        let mut vhdl_captures = vhdl::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut crystal_captures =
            crystal::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut pony_captures = pony::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut fish_captures = fish::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut hdl_captures = hdl::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut v_captures = v::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut rust_captures = rust::CaptureCache::default();
        let mut eiffel_captures = eiffel::CaptureCache::new(limits.captures.min(limits.body_nodes));
        let mut eiffel_formal_reads = eiffel_formal_reads::CaptureCache::new(
            input.source,
            input.tree.root_node(),
            limits.captures.min(limits.body_nodes),
            complete_file_input && input.family == GrammarFamily::Eiffel,
            input.cancellation,
        )?;
        let mut ocaml_captures = ocaml::CaptureCache::new(limits.captures.min(limits.body_nodes))
            .with_complete_context(matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len()));
        // A full-extent root can still omit bytes between included ranges, while
        // standalone roots may exclude leading or trailing trivia from their span.
        let fsharp_complete_source = !input.normalize_calls
            || !matches!(
                input.family,
                GrammarFamily::FSharp | GrammarFamily::FSharpSignature
            )
            || matches!(input.tree.included_ranges().as_slice(), [range]
                if range.start_byte == 0 && range.end_byte >= input.source.len());

        let admitted_ranges = input.tree.included_ranges();
        let jsx_complete_source = matches!(
            input.family,
            GrammarFamily::JavaScript | GrammarFamily::TypeScript
        ) && matches!(admitted_ranges.as_slice(), [range]
            if range.start_byte == 0 && range.end_byte >= input.source.len());

        let vbnet_context = input.family != GrammarFamily::VbNet
            || vbnet::preprocessing_context(
                input.tree.root_node(),
                limits.body_nodes,
                input.cancellation,
            )?;

        'query: while let Some(query_match) = matches.next() {
            if match_count >= limits.matches {
                limit = Some(QueryLimit::Match);
                break;
            }
            match_count = match_count
                .checked_add(1)
                .ok_or_else(|| query_failure("query-match-accounting"))?;
            native_matches = native_matches
                .checked_add(1)
                .ok_or_else(|| query_failure("query-native-match-accounting"))?;
            for capture in query_match.captures {
                if capture_count >= limits.captures {
                    refusal = Some(IdentityRefusal::capture_slots(
                        capture_count,
                        limits.captures,
                    ));
                    limit = Some(QueryLimit::Capture);
                    break 'query;
                }
                capture_count = capture_count
                    .checked_add(1)
                    .ok_or_else(|| query_failure("query-capture-accounting"))?;
                native_captures = native_captures
                    .checked_add(1)
                    .ok_or_else(|| query_failure("query-native-capture-accounting"))?;
                let role = self
                    .role_for_capture(capture.index)
                    .ok_or_else(|| query_failure("query-capture-role"))?;
                let mut lexical_value = false;
                if role == StructuralRole::Reference
                    && vba_calls.contains(capture.node.byte_range())
                {
                    continue;
                }
                if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Reference
                    && ecmascript::is_static_expression_object_key(capture.node)
                {
                    // A static object key names a property, not a lexical value read.
                    continue;
                }
                if input.family == GrammarFamily::Lua
                    && role == StructuralRole::Reference
                    && lua_nonlexical_identifier(capture.node)
                {
                    // Member accesses retain their complete qualified capture;
                    // literal keys, labels and binding attributes are not lexical reads.
                    continue;
                }
                if input.family == GrammarFamily::TypeScript
                    && let Some((statement, syntax)) =
                        ecmascript::umd_namespace_export_capture(capture.node, role)
                {
                    if complete_file_input && !statement.has_error() && !capture.node.is_missing() {
                        retain(QueryCandidate {
                            start: capture.node.start_byte(),
                            end: capture.node.end_byte(),
                            role,
                            syntax,
                            required: true,
                            native_depth: 0,
                        })?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::TypeScript
                    && let Some((ambient, name)) =
                        ecmascript::typescript_quoted_module_capture(capture.node, role)
                {
                    if complete_file_input
                        && !ambient.has_error()
                        && !name.is_missing()
                        && let Ok(written) = name.utf8_text(input.source)
                        && written.len() <= 4096
                    {
                        use ecmascript::TypeScriptModuleSyntax;
                        let mode = match typescript_module_syntax {
                            Some(mode) => mode,
                            None => {
                                let mode = ecmascript::typescript_module_syntax(
                                    input.tree.root_node(),
                                    limits.body_nodes,
                                    input.cancellation,
                                )?;
                                typescript_module_syntax = Some(mode);
                                mode
                            }
                        };
                        let name_allowed = match mode {
                            TypeScriptModuleSyntax::External => {
                                rootlight_adapter_sdk::typescript_module_augmentation_name(
                                    written,
                                    4096,
                                    input.cancellation,
                                )?
                            }
                            TypeScriptModuleSyntax::Script => {
                                rootlight_adapter_sdk::typescript_ambient_external_module_name(
                                    written,
                                    4096,
                                    input.cancellation,
                                )?
                            }
                            TypeScriptModuleSyntax::Unobserved => None,
                        };
                        let syntax = match (mode, role) {
                            (TypeScriptModuleSyntax::External, StructuralRole::Declaration) => {
                                "typescript.module_augmentation"
                            }
                            (TypeScriptModuleSyntax::External, StructuralRole::Definition) => {
                                "typescript.module_augmentation_name"
                            }
                            (TypeScriptModuleSyntax::Script, StructuralRole::Declaration) => {
                                "typescript.ambient_external_module"
                            }
                            (TypeScriptModuleSyntax::Script, StructuralRole::Definition) => {
                                "typescript.ambient_external_module_name"
                            }
                            _ => continue,
                        };
                        if name_allowed.is_some() {
                            retain(QueryCandidate {
                                start: capture.node.start_byte(),
                                end: capture.node.end_byte(),
                                role,
                                syntax,
                                required: true,
                                native_depth: 0,
                            })?;
                        }
                    }
                    continue;
                }
                let mut capture = *capture;
                if input.family == GrammarFamily::Python
                    && role == StructuralRole::Signature
                    && !input.normalize_calls
                    && capture.node.kind() == "assignment"
                {
                    python_variables.record_receiver_slot_definitions(
                        input.tree.root_node(),
                        capture.node,
                        input.cancellation,
                        &mut retain,
                    )?;
                    if python_variables.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::PythonModuleVariables,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::Python
                    && role == StructuralRole::Scope
                    && python_variables::CaptureCache::receiver_effect_probe(capture.node)
                {
                    continue;
                }
                if input.family == GrammarFamily::Python
                    && role == StructuralRole::Signature
                    && matches!(
                        capture.node.kind(),
                        "import_statement" | "import_from_statement"
                    )
                {
                    python_variables.refine_import_bindings(
                        input.tree.root_node(),
                        capture.node,
                        input.cancellation,
                        &mut retain,
                    )?;
                    if python_variables.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::PythonModuleVariables,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Python && role == StructuralRole::Expression {
                    let receiver_proof = !input.normalize_calls
                        && python_variables::CaptureCache::receiver_effect_probe(capture.node);
                    if capture.node.kind() == "assignment" && !receiver_proof {
                        python_variables.refine_annotation_declaration(
                            input.tree.root_node(),
                            capture.node,
                            input.cancellation,
                            &mut retain,
                        )?;
                    }
                    python_written_effects::record(
                        capture.node,
                        input.source,
                        input.cancellation,
                        &mut |mut candidate| {
                            if python_variables.refine_receiver_field_effect(
                                input.tree.root_node(),
                                capture.node,
                                &mut candidate,
                                input.cancellation,
                                &mut |field| {
                                    if receiver_proof {
                                        retain(field)?;
                                    }
                                    Ok(())
                                },
                            )? {
                                if receiver_proof {
                                    retain(candidate)?;
                                }
                                return Ok(());
                            }
                            if receiver_proof
                                && !(capture.node.kind() == "for_statement"
                                    && candidate.syntax == "python.written_store")
                            {
                                return Ok(());
                            }
                            if candidate.syntax == "python.written_store" {
                                if let Some(name) =
                                    python_variables::CaptureCache::lexical_identifier_at(
                                        capture.node,
                                        &candidate,
                                    )
                                    && (matches!(
                                        capture.node.kind(),
                                        "except_clause" | "case_clause"
                                    ) || python_written_effects::lexical_assignment(
                                        name,
                                        input.cancellation,
                                    )?
                                    .is_some())
                                    && python_parameter_reads
                                        .certifies_lexical_formal(name, input.cancellation)?
                                {
                                    candidate.syntax = "python.parameter_assignment_write";
                                    candidate.required = true;
                                } else {
                                    python_variables.refine_binding_write(
                                        input.tree.root_node(),
                                        capture.node,
                                        &mut candidate,
                                        input.cancellation,
                                        &mut retain,
                                    )?;
                                }
                            }
                            if candidate.syntax == "python.written_name_load"
                                && python_variables.refine_comprehension_read(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?
                            {
                                return retain(candidate);
                            }
                            let type_marker = if candidate.syntax == "python.written_name_load" {
                                python_variables.refine_type_use(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?
                            } else {
                                None
                            };
                            let marker = if type_marker.is_some() {
                                type_marker
                            } else {
                                python_variables.refine_directive_effect(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?
                            };
                            if let Some(marker) = marker {
                                retain(marker)?;
                            }
                            if matches!(
                                candidate.syntax,
                                "python.written_name_load" | "python.augmented_target_load"
                            ) {
                                python_variables.refine_lexical_load(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?;
                            }
                            retain(candidate)
                        },
                    )?;
                    if python_parameter_reads.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::PythonParameterReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if python_variables.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::PythonModuleVariables,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Python && role == StructuralRole::Call {
                    capture.node = python_call_expression(capture.node, input.cancellation)?;
                }
                if input.family == GrammarFamily::Python
                    && capture.node.kind() == "type"
                    && matches!(
                        role,
                        StructuralRole::Declaration | StructuralRole::Definition
                    )
                {
                    if let Some(binder) = python_parameters::type_parameter_binder(capture.node) {
                        retain(QueryCandidate {
                            start: binder.start_byte(),
                            end: binder.end_byte(),
                            role,
                            syntax: "python.type_parameter",
                            required: true,
                            native_depth: 0,
                        })?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Go
                    && go_parameters::is_parameter_capture(capture.node, role)
                {
                    if let Some(candidate) = go_parameters::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::C
                    && c_parameters::is_parameter_capture(capture.node, role)
                {
                    if let Some(candidate) =
                        c_parameters::candidate(capture.node, role, input.cancellation)?
                    {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Clojure {
                    let candidate = clojure::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut clojure_captures,
                    )?;
                    if clojure_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::ClojureCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Racket {
                    let keep = racket::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut racket_captures,
                    )?;
                    if racket_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::RacketCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if keep {
                        retain(racket::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                            &mut racket_captures,
                        )?)?;
                    }
                    if racket_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::RacketCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Ada {
                    if ada::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(ada::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Zig {
                    if zig::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(zig::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Hcl {
                    if hcl::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(hcl::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::ActionScript {
                    let candidate = actionscript_captures.candidate(
                        capture.node,
                        role,
                        input.tree.root_node(),
                        input.cancellation,
                    )?;
                    if actionscript_captures.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::ActionScriptCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if let Some(context) = &slang_context {
                    if let Some(candidate) =
                        context.candidate(capture.node, role, input.source, input.cancellation)?
                    {
                        retain(candidate)?;
                    }
                    continue;
                }
                if let Some(context) = &llvm_context {
                    if let Some(candidate) =
                        context.candidate(capture.node, role, input.source, input.cancellation)?
                    {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Svelte {
                    if let Some(candidate) = svelte::candidate(
                        capture.node,
                        role,
                        input.tree.root_node(),
                        input.source,
                        complete_file_input,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    continue;
                }
                if let Some(context) = &jsonnet_context {
                    if let Some(candidate) =
                        context.candidate(capture.node, role, input.source, input.cancellation)?
                    {
                        retain(candidate)?;
                        // A mandatory written function scope retains its full
                        // lexical certificate at the identity floor too.
                        if role == StructuralRole::Scope
                            && let Some(companion) = context.candidate(
                                capture.node,
                                StructuralRole::Expression,
                                input.source,
                                input.cancellation,
                            )?
                        {
                            retain(companion)?;
                        }
                    }
                    continue;
                }
                if let Some(context) = &starlark_context {
                    if let Some(candidate) =
                        context.candidate(capture.node, role, input.source, input.cancellation)?
                    {
                        retain(candidate)?;
                        // The mandatory native function scope owns its complete
                        // lexical-context companion independently of optional uses.
                        if role == StructuralRole::Scope
                            && capture.node.kind() == "function_definition"
                            && let Some(context) = context.candidate(
                                capture.node,
                                StructuralRole::Expression,
                                input.source,
                                input.cancellation,
                            )?
                        {
                            retain(context)?;
                        }
                    }
                    continue;
                }
                if input.family == GrammarFamily::Q {
                    let candidate = q::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut q_captures,
                    )?;
                    if q_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::QCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Hack {
                    let candidate = hack_captures.candidate(
                        capture.node,
                        role,
                        input.tree.root_node(),
                        input.cancellation,
                    )?;
                    if hack_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HackCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::VbNet {
                    if let Some(candidate) = vbnet::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.tree.root_node(),
                        complete_file_input,
                        vbnet_context,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Abap {
                    if let Some(candidate) = abap::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.tree.root_node(),
                        complete_file_input,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Vento {
                    if let Some(candidate) = vento::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.tree.root_node(),
                        complete_file_input,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Gyp {
                    let candidate = gyp_captures.candidate(
                        capture.node,
                        role,
                        input.tree.root_node(),
                        complete_file_input,
                        input.cancellation,
                    )?;
                    if gyp_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::GypCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::JsonSchema {
                    let candidate = json_schema::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut json_schema_captures,
                    )?;
                    if json_schema_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::JsonSchemaCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Chapel {
                    let candidate = chapel::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut chapel_captures,
                    )?;
                    if chapel_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::ChapelCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::StandardMl {
                    let candidate = sml_wat::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut sml_captures,
                    )?;
                    if sml_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::SmlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Wat {
                    let candidate = sml_wat::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut wat_captures,
                    )?;
                    if wat_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::WatCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Dockerfile {
                    let candidate = dockerfile::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut dockerfile_captures,
                    )?;
                    if dockerfile_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::DockerCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Idris {
                    let candidate = idris::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut idris_captures,
                    )?;
                    if idris_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::IdrisCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Sed {
                    let candidate =
                        sed::candidate(capture.node, role, input.cancellation, &mut sed_captures)?;
                    if sed_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::SedCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Wolfram {
                    let candidate = wolfram::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut wolfram_captures,
                    )?;
                    if wolfram_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::WolframCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Lean {
                    let candidate = lean::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut lean_captures,
                    )?;
                    if lean_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::LeanCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Liquid {
                    let candidate = liquid::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut liquid_captures,
                    )?;
                    if liquid_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::LiquidCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Erb {
                    retain(erb::candidate(capture.node, role, input.cancellation)?)?;
                    continue;
                }
                if input.family == GrammarFamily::Nushell {
                    if let Some(candidate) =
                        nushell::candidate(capture.node, role, input.source, input.cancellation)?
                    {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Handlebars {
                    let candidate = handlebars::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut handlebars_captures,
                    )?;
                    if handlebars_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HandlebarsCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Pug {
                    let candidate =
                        pug::candidate(capture.node, role, input.cancellation, &mut pug_captures)?;
                    if pug_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::PugCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Coffeescript {
                    let candidate = coffeescript::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut coffeescript_captures,
                    )?;
                    if coffeescript_captures.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::CoffeescriptCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Meson {
                    let candidate = meson::candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &mut meson_captures,
                    )?;
                    if meson_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::MesonCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Gdscript {
                    let candidate = gdscript::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut gdscript_captures,
                    )?;
                    if gdscript_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::GdscriptCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Qsharp {
                    let candidate = qsharp::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut qsharp_captures,
                    )?;
                    if qsharp_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::QsharpCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Mojo {
                    let candidate = mojo::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut mojo_captures,
                    )?;
                    if mojo_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::MojoCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Haxe {
                    let candidate = haxe::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut haxe_captures,
                    )?;
                    if haxe_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HaxeCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Qml {
                    let candidate = qml::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut qml_captures,
                    )?;
                    if qml_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::QmlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Hare {
                    let candidate = hare::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut hare_captures,
                    )?;
                    if hare_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HareCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Ring {
                    let candidate = ring::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut ring_captures,
                    )?;
                    if ring_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::RingCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Modelica {
                    let candidate = modelica::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut modelica_captures,
                    )?;
                    if modelica_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::ModelicaCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::D {
                    if d::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(d::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Cue {
                    if cue::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(cue::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Crystal {
                    let candidate = crystal::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut crystal_captures,
                    )?;
                    if crystal_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CrystalCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Pony {
                    let candidate = pony::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut pony_captures,
                    )?;
                    if pony_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::PonyCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Fish {
                    let candidate = fish::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut fish_captures,
                    )?;
                    if fish_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::FishCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Nim {
                    if nim::retain_capture(capture.node, role, input.source, input.cancellation)? {
                        retain(nim::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Vhdl {
                    let candidate = vhdl::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut vhdl_captures,
                    )?;
                    if vhdl_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::VhdlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Coq {
                    let candidate = coq::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut coq_captures,
                    )?;
                    if coq_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CoqCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    let reference = coq::required_reference_candidate(
                        capture.node,
                        role,
                        input.cancellation,
                        &coq_captures,
                    )?;
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    if let Some(reference) = reference {
                        retain(reference)?;
                    }
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::Ocaml | GrammarFamily::OcamlInterface
                ) {
                    let certificates = ocaml::binding_candidates(
                        input.family,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut ocaml_captures,
                    )?;
                    let specialized = certificates.iter().any(Option::is_some);
                    for certificate in certificates.into_iter().flatten() {
                        retain(certificate)?;
                    }
                    if specialized
                        && matches!(role, StructuralRole::Reference | StructuralRole::Call)
                    {
                        continue;
                    }
                    let candidate = ocaml::candidate(
                        input.family,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut ocaml_captures,
                    )?;
                    if ocaml_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::OcamlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::Verilog | GrammarFamily::SystemVerilog
                ) {
                    let candidate = hdl::candidate(
                        input.family,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut hdl_captures,
                    )?;
                    if hdl_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HdlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::V {
                    let candidate = v::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut v_captures,
                    )?;
                    if v_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::VCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Eiffel {
                    let candidate = if let Some(candidate) =
                        eiffel_formal_reads.candidate(capture.node, role, input.cancellation)?
                    {
                        Some(candidate)
                    } else {
                        eiffel::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                            &mut eiffel_captures,
                        )?
                    };
                    if eiffel_formal_reads.exhausted() {
                        refusal = Some(IdentityRefusal::checked_helper(
                            RefusalOrigin::EiffelFormalReads,
                            eiffel_formal_reads.initial_work(),
                            eiffel_formal_reads.remaining_work(),
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if eiffel_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::EiffelCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Julia {
                    let candidate = julia::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut julia_captures,
                    )?;
                    if julia_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::JuliaCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::CMake {
                    let candidate = cmake::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut cmake_captures,
                    )?;
                    if cmake_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CmakeCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if matches!(input.family, GrammarFamily::Xml | GrammarFamily::Dtd) {
                    let candidate = xml::candidate(
                        input.family,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut xml_captures,
                    )?;
                    if xml_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::XmlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(candidate) = candidate {
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Wgsl {
                    let admitted = wgsl::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut wgsl_captures,
                    )?;
                    if wgsl_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::WgslCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Hlsl {
                    let admitted = hlsl::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut hlsl_captures,
                    )?;
                    if hlsl_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::HlslCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Glsl {
                    let admitted = glsl::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut glsl_captures,
                    )?;
                    if glsl_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::GlslCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Assembly {
                    let admitted = assembly::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut assembly_captures,
                    )?;
                    if assembly_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::AssemblyCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::CommonLisp {
                    let admitted = common_lisp::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut common_lisp_captures,
                    )?;
                    if common_lisp_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CommonLispCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Scheme {
                    let admitted = scheme::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut scheme_captures,
                    )?;
                    if scheme_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::SchemeCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Pascal {
                    let admitted = pascal::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut pascal_captures,
                    )?;
                    if pascal_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::PascalCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Apex {
                    let admitted = apex::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut apex_captures,
                    )?;
                    if apex_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::ApexCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Sas {
                    let admitted = sas::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut sas_captures,
                    )?;
                    if sas_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::SasCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                if input.family == GrammarFamily::PlSql {
                    let admitted = plsql::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut plsql_captures,
                    )?;
                    if plsql_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::PlsqlCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted {
                        continue;
                    }
                }
                // Package identity needs a complete local header, even when later
                // source-file recovery leaves that header's identity intact.
                if input.family == GrammarFamily::Kotlin
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "qualified_identifier"
                    && (capture.node.is_missing()
                        || !capture.node.parent().is_some_and(|header| {
                            header.kind() == "package_header"
                                && !header.is_missing()
                                && !header.has_error()
                                && header
                                    .parent()
                                    .is_some_and(|owner| owner.kind() == "source_file")
                        }))
                {
                    continue;
                }
                if input.family == GrammarFamily::Capnp
                    && !capnp::retain_capture(capture.node, role, input.source, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Fortran {
                    if fortran::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        let mut candidate = fortran::candidate(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?;
                        if role == StructuralRole::Call
                            && fortran_calls.direct_call(capture.node, input.cancellation)?
                        {
                            candidate.syntax = "fortran.direct_module_subroutine";
                        }
                        if fortran_calls.exhausted() {
                            return Err(fortran_calls.exhaustion_error());
                        }
                        retain(candidate)?;
                    }
                    continue;
                }
                if input.family == GrammarFamily::Groovy
                    && role == StructuralRole::Reference
                    && groovy::nonlexical_identifier(capture.node)
                {
                    continue;
                }
                if input.family == GrammarFamily::Cpp
                    && role == StructuralRole::Reference
                    && cpp_namespace_name_component(capture.node, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Perl
                    && !perl::retain_capture(capture.node, role, input.source, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Matlab
                    && !matlab::retain_capture(capture.node, role, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Haskell
                    && !haskell::retain_capture(capture.node, role, input.cancellation)?
                {
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::FSharp | GrammarFamily::FSharpSignature
                ) {
                    if role == StructuralRole::Expression
                        && capture.node.kind() == "file"
                        && !fsharp_complete_source
                    {
                        continue;
                    }
                    let admitted = fsharp::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut fsharp_captures,
                    );
                    if fsharp_captures.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::FsharpCaptures));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !admitted? {
                        continue;
                    }
                }
                if matches!(
                    input.family,
                    GrammarFamily::CobolFixed | GrammarFamily::CobolFree
                ) && !cobol::retain_capture(
                    capture.node,
                    role,
                    input.source,
                    input.cancellation,
                )? {
                    continue;
                }
                if input.family.is_classic_basic()
                    && role == StructuralRole::Reference
                    && vba::is_pointer_fragment(capture.node, input.source, input.cancellation)?
                {
                    continue;
                }
                if input.family.is_classic_basic()
                    && role == StructuralRole::Expression
                    && capture.node.kind() == "assignment_statement"
                    && !vba::implicit_comparison_statement(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family.is_classic_basic()
                    && !vba::retain_capture(capture.node, role, input.source)
                {
                    continue;
                }
                if input.family.is_classic_basic()
                    && role == StructuralRole::Reference
                    && let Some(member) = vba::self_member_node(capture.node, input.source)
                {
                    capture.node = member;
                }
                if input.family.is_classic_basic()
                    && capture.node.kind() == "source_file"
                    && role == StructuralRole::Signature
                {
                    let Some(header) =
                        vba::class_header(capture.node, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    capture.node = header;
                }
                if input.family.is_classic_basic()
                    && capture.node.kind() == "source_file"
                    && matches!(role, StructuralRole::Definition | StructuralRole::Reference)
                {
                    let Some(name) =
                        vba::module_name_node(capture.node, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    let proven = input
                        .source
                        .get(name.byte_range())
                        .and_then(|text| std::str::from_utf8(text).ok())
                        .and_then(rootlight_adapter_sdk::vba_module_name)
                        .is_some();
                    if proven != (role == StructuralRole::Definition) {
                        continue;
                    }
                    capture.node = name;
                }
                if input.family == GrammarFamily::Nix {
                    if !nix::retain_capture(capture.node, role) {
                        continue;
                    }
                    if role == StructuralRole::Definition {
                        let Some(name) =
                            nix::definition_node(capture.node, input.source, input.cancellation)?
                        else {
                            continue;
                        };
                        capture.node = name;
                    }
                    if role == StructuralRole::Expression {
                        capture.node = nix::expression_node(capture.node, input.cancellation)?;
                    }
                }
                if input.family == GrammarFamily::ObjectiveC
                    && !objective_c_parameters.retain(capture.node, role, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::ObjectiveC
                    && !objective_c::retain_capture(capture.node, role)
                {
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::JavaScript | GrammarFamily::TypeScript
                ) {
                    if role == StructuralRole::Signature && capture.node.kind() == "with_statement"
                    {
                        let syntax = if input.family == GrammarFamily::JavaScript {
                            "javascript.dynamic_with"
                        } else {
                            "typescript.dynamic_with"
                        };
                        retain(QueryCandidate {
                            start: capture.node.start_byte(),
                            end: capture.node.end_byte(),
                            role,
                            syntax,
                            native_depth: native_depth(capture.node, input.cancellation)?,
                            required: true,
                        })?;
                        continue;
                    }
                    if role == StructuralRole::Reference {
                        if let Some((leaf, operation)) = crate::ecmascript_value_loads::capture(
                            input.family,
                            capture.node,
                            input.source,
                            &admitted_ranges,
                            input.cancellation,
                        )? {
                            lexical_value = capture.node.kind() == "identifier";
                            retain(operation)?;
                            retain(leaf)?;
                        }
                        if matches!(
                            capture.node.kind(),
                            "undefined" | "subscript_expression" | "private_property_identifier"
                        ) {
                            continue;
                        }
                    }
                }
                if matches!(
                    input.family,
                    GrammarFamily::JavaScript | GrammarFamily::TypeScript
                ) && !jsx::retain_capture(
                    capture.node,
                    role,
                    lexical_value,
                    input.source,
                    jsx_complete_source,
                    input.cancellation,
                )? {
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::JavaScript | GrammarFamily::TypeScript
                ) && crate::ecmascript_identifier_effects::reserved(capture.node, role)
                {
                    if !input.tree.included_ranges().iter().any(|range| {
                        range.start_byte <= capture.node.start_byte()
                            && capture.node.end_byte() <= range.end_byte
                    }) {
                        continue;
                    }
                    if let Some(candidates) = crate::ecmascript_identifier_effects::capture(
                        input.family,
                        capture.node,
                        input.source,
                        input.cancellation,
                    )? {
                        for candidate in candidates.into_iter().flatten() {
                            retain(candidate)?;
                        }
                    }
                    continue;
                }
                if matches!(
                    input.family,
                    GrammarFamily::JavaScript | GrammarFamily::TypeScript
                ) && role == StructuralRole::Signature
                    && let Some(candidate) = ecmascript::default_export_operand(
                        input.family,
                        capture.node,
                        input.cancellation,
                    )?
                {
                    retain(candidate)?;
                    if capture.node.kind() != "object" {
                        continue;
                    }
                }
                if input.family == GrammarFamily::JavaScript {
                    match ecmascript::object_fields::javascript_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        ecmascript::object_fields::Capture::Other => {}
                        ecmascript::object_fields::Capture::Refused => continue,
                        ecmascript::object_fields::Capture::Candidate(candidate) => {
                            retain(candidate)?;
                            continue;
                        }
                    }
                }
                let shape_candidate = if input.family == GrammarFamily::TypeScript {
                    if typescript_assignment_writes::reserved(capture.node, role) {
                        if let Some(candidate) = typescript_assignment_writes::capture(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )? {
                            retain(candidate)?;
                        }
                        continue;
                    }
                    if let Some(candidates) = ecmascript::object_fields::spread_candidates(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        for candidate in candidates {
                            retain(candidate)?;
                        }
                    }
                    if let Some(candidates) =
                        ecmascript::object_fields::parameter_member_candidates(
                            capture.node,
                            role,
                            input.source,
                            input.cancellation,
                        )?
                    {
                        for candidate in candidates {
                            retain(candidate)?;
                        }
                    }
                    if let Some(candidate) = ecmascript::object_fields::key_expression_candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    match ecmascript::object_fields::capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        ecmascript::object_fields::Capture::Other => {}
                        ecmascript::object_fields::Capture::Refused => continue,
                        ecmascript::object_fields::Capture::Candidate(candidate) => {
                            retain(candidate)?;
                            continue;
                        }
                    }
                    match typescript_computed_methods::capture(
                        capture.node,
                        role,
                        input.source,
                        limits.body_nodes,
                        input.cancellation,
                    )? {
                        typescript_computed_methods::Capture::Other => {}
                        typescript_computed_methods::Capture::Refused => continue,
                        typescript_computed_methods::Capture::Candidate(candidate) => {
                            retain(candidate)?;
                            continue;
                        }
                    }
                    for candidate in typescript_computed_keys.candidates(
                        capture.node,
                        role,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    if let Some(owner) = typescript_shapes.owner_candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        retain(owner)?;
                    }
                    match typescript_shapes.capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )? {
                        ecmascript::type_shapes::Capture::Other => None,
                        ecmascript::type_shapes::Capture::Refused => continue,
                        ecmascript::type_shapes::Capture::Candidate(candidate) => {
                            if role == StructuralRole::Signature
                                && let Some(syntax) =
                                    ecmascript::binding_signature_syntax(input.family, capture.node)
                                && syntax != candidate.syntax
                            {
                                // Shape ownership and conditional-field ownership
                                // are independent witnesses at the same source range.
                                retain(QueryCandidate {
                                    syntax,
                                    ..candidate
                                })?;
                            }
                            Some(candidate)
                        }
                    }
                } else {
                    None
                };
                if shape_candidate.is_none()
                    && matches!(
                        input.family,
                        GrammarFamily::JavaScript | GrammarFamily::TypeScript
                    )
                    && !ecmascript::retain_capture(
                        input.family,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::PowerShell
                    && !powershell::retain_capture(capture.node, role)
                {
                    continue;
                }
                if input.family == GrammarFamily::Rust
                    && !rust_captures.retain(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::Dart && !dart::retain_capture(capture.node, role)
                {
                    continue;
                }
                if input.family == GrammarFamily::Scala
                    && !scala::retain_capture(capture.node, role, input.source)
                {
                    continue;
                }
                if input.family == GrammarFamily::R {
                    if matches!(
                        role,
                        StructuralRole::Declaration
                            | StructuralRole::Definition
                            | StructuralRole::Signature
                    ) {
                        let Some(binding) = r::declaration(capture.node, input.source) else {
                            continue;
                        };
                        if role == StructuralRole::Signature && binding.function.is_none() {
                            continue;
                        }
                        if role == StructuralRole::Definition {
                            let Some(name) = binding.name else {
                                continue;
                            };
                            capture.node = name;
                        }
                    } else if role == StructuralRole::Reference
                        && r::is_nonlexical_name(capture.node, input.source)
                    {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Sql
                    && !sql_admission::retain(capture.node, role, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Sql
                    && role == StructuralRole::Reference
                    && sql::is_declared_name(capture.node)
                {
                    continue;
                }
                if input.family == GrammarFamily::Sql && role == StructuralRole::Definition {
                    let Some(name) = sql::declaration_name(capture.node, input.cancellation)?
                    else {
                        continue;
                    };
                    capture.node = name;
                }
                let c_macro_end = if let Some(dialect) = c_dialect
                    && matches!(capture.node.kind(), "preproc_def" | "preproc_function_def")
                {
                    let Some(end) = c::macro_end(
                        capture.node,
                        input.source,
                        c_included_ranges.as_deref().unwrap_or(&[]),
                        dialect,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Some(end)
                } else {
                    None
                };
                if let Some(dialect) = c_dialect
                    && matches!(capture.node.kind(), "preproc_def" | "preproc_function_def")
                    && matches!(
                        role,
                        StructuralRole::Signature | StructuralRole::StringLiteral
                    )
                {
                    let mode = if role == StructuralRole::Signature {
                        c::ReplacementMode::Gaps
                    } else {
                        c::ReplacementMode::Lexical
                    };
                    let generated = c::replacement_candidates(
                        capture.node,
                        input.source,
                        c_macro_end.ok_or_else(|| query_failure("query-c-preprocessor-owner"))?,
                        mode,
                        limits.captures.saturating_sub(capture_count),
                        dialect,
                        input.cancellation,
                        &mut |candidate| {
                            capture_count = capture_count
                                .checked_add(1)
                                .ok_or_else(|| query_failure("query-capture-accounting"))?;
                            retain(candidate)
                        },
                    )?;
                    if generated.exhausted {
                        refusal = Some(IdentityRefusal::generated_slots(
                            capture_count,
                            limits.captures,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if role == StructuralRole::StringLiteral {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Groovy
                    && !groovy_calls.retain(capture.node, role, input.cancellation)?
                {
                    continue;
                }
                if input.family == GrammarFamily::Thrift
                    && !thrift::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::Graphql
                    && !graphql::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::Elixir
                    && !elixir::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::Protobuf
                    && !protobuf::retain_capture(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    continue;
                }
                if input.family == GrammarFamily::Css
                    && complete_file_input
                    && role == StructuralRole::Module
                    && capture.node.kind() == "stylesheet"
                    && let Some(fonts) = font_family::collect(
                        capture.node,
                        input.source,
                        limits.body_nodes,
                        input.cancellation,
                    )?
                {
                    for (sites, syntax) in [
                        (fonts.declarations, "css.named_family_descriptor"),
                        (fonts.uses, "css.named_family_use"),
                    ] {
                        for (start, end) in sites {
                            input.cancellation.check()?;
                            retain(QueryCandidate {
                                start,
                                end,
                                role: StructuralRole::Reference,
                                syntax,
                                required: true,
                                native_depth: 0,
                            })?;
                        }
                    }
                }
                if input.family == GrammarFamily::JavaScript
                    && role == StructuralRole::Signature
                    && capture.node.kind() == "program"
                {
                    if let Some(proof) = &local_constructors {
                        for (&start, &end) in &proof.functions {
                            input.cancellation.check()?;
                            retain(QueryCandidate {
                                start,
                                end,
                                role: StructuralRole::Declaration,
                                syntax: "javascript.bound_constructor_function",
                                required: true,
                                native_depth: 0,
                            })?;
                            retain(QueryCandidate {
                                start,
                                end: start + 8,
                                role: StructuralRole::Definition,
                                syntax: "javascript.bound_function_keyword",
                                required: true,
                                native_depth: 0,
                            })?;
                        }
                    }
                    for candidate in javascript_const_receivers.candidates(
                        capture.node,
                        role,
                        input.cancellation,
                    )? {
                        retain(candidate)?;
                    }
                    if javascript_const_receivers.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::JavascriptConstReceivers,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    continue;
                }
                if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Signature
                    && capture.node.kind() == "program"
                {
                    for candidate in
                        typescript_const.candidates(capture.node, role, input.cancellation)?
                    {
                        retain(candidate)?;
                    }
                    if typescript_const.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::TypescriptConst));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    continue;
                }
                let candidate = if let Some(candidate) = shape_candidate {
                    Ok(candidate)
                } else if input.family == GrammarFamily::Dql {
                    let Some(candidate) =
                        dql::candidate(capture.node, role, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::NQuadsDgraph {
                    let Some(candidate) = nquads_dgraph::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::NQuads {
                    let Some(candidate) =
                        nquads::candidate(capture.node, role, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::NTriples {
                    let Some(candidate) =
                        ntriples::candidate(capture.node, role, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::Sparql {
                    let Some(candidate) =
                        sparql::candidate(capture.node, role, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::N3 {
                    let Some(candidate) = n3::candidate(capture.node, role, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::Trig {
                    let Some(candidate) = trig::candidate(
                        turtle_context
                            .as_ref()
                            .ok_or_else(|| query_failure("query-trig-context"))?,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::Turtle {
                    let Some(candidate) = turtle::candidate(
                        turtle_context
                            .as_ref()
                            .ok_or_else(|| query_failure("query-turtle-context"))?,
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::TypeSpec {
                    let Some(candidate) = typespec_context
                        .as_ref()
                        .ok_or_else(|| query_failure("query-typespec-context"))?
                        .candidate(capture.node, role, input.source, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::Protobuf {
                    protobuf::candidate(capture.node, role, input.source, input.cancellation)
                } else if input.family == GrammarFamily::Thrift {
                    thrift::candidate(capture.node, role, input.source, input.cancellation)
                } else if input.family == GrammarFamily::Elixir {
                    elixir::candidate(capture.node, role, input.source, input.cancellation)
                } else if input.family == GrammarFamily::Wesl {
                    let Some(candidate) = wesl::candidate(capture.node, role, input.cancellation)?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::Wgsl {
                    wgsl::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut wgsl_captures,
                    )
                } else if input.family == GrammarFamily::Hlsl {
                    hlsl::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut hlsl_captures,
                    )
                } else if input.family == GrammarFamily::Glsl {
                    glsl::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut glsl_captures,
                    )
                } else if input.family == GrammarFamily::Assembly {
                    assembly::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut assembly_captures,
                    )
                } else if input.family == GrammarFamily::CommonLisp {
                    common_lisp::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut common_lisp_captures,
                    )
                } else if input.family == GrammarFamily::Scheme {
                    scheme::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut scheme_captures,
                    )
                } else if input.family == GrammarFamily::Pascal {
                    pascal::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut pascal_captures,
                    )
                } else if input.family == GrammarFamily::Apex {
                    apex::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut apex_captures,
                    )
                } else if input.family == GrammarFamily::Sas {
                    sas::candidate(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                        &mut sas_captures,
                    )
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Signature
                    && matches!(
                        capture.node.kind(),
                        "required_parameter" | "optional_parameter"
                    )
                {
                    if !ecmascript::typescript_parameter_field_owner(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )? {
                        continue;
                    }
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.parameter_field_owner",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && ((capture.node.kind() == "class"
                        && matches!(role, StructuralRole::Declaration | StructuralRole::Scope))
                        || (capture.node.kind() == "type_identifier"
                            && matches!(
                                role,
                                StructuralRole::Definition | StructuralRole::Signature
                            )
                            && capture
                                .node
                                .parent()
                                .is_some_and(|owner| owner.kind() == "class")))
                {
                    let Some(candidate) = ecmascript::typescript_named_class_expression(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "type_identifier"
                    && ecmascript::typescript_local_type_alias(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.local_type_alias.type_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_parameter_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.parameter_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_function_return_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.function_return_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_variable_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.variable_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_interface_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.interface_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_class_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.class_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_alias_field_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.alias_field.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Definition
                    && capture.node.kind() == "property_identifier"
                    && let Some(property) = capture.node.parent()
                    && property.kind() == "property_signature"
                    && ecmascript::typescript_type_alias_property(
                        property,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax: "typescript.type_alias.property_identifier",
                        required: false,
                        native_depth: 0,
                    })
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Signature
                    && let Some(candidate) = ecmascript::typescript_heritage(capture.node)
                {
                    Ok(candidate)
                } else if input.family == GrammarFamily::TypeScript
                    && ecmascript::is_typescript_member_capture(capture.node, role)
                {
                    let Some(candidate) = ecmascript::typescript_member(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Signature
                    && capture.node.kind() == "type_identifier"
                    && capture
                        .node
                        .parent()
                        .is_some_and(|owner| owner.kind() == "interface_declaration")
                {
                    let Some(candidate) = ecmascript::typescript_interface_header(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if input.family == GrammarFamily::TypeScript
                    && role == StructuralRole::Signature
                    && capture.node.parent().is_some_and(|owner| {
                        matches!(
                            (owner.kind(), capture.node.kind()),
                            (
                                "class_declaration" | "abstract_class_declaration",
                                "type_identifier"
                            ) | ("enum_declaration", "identifier")
                        )
                    })
                {
                    let Some(candidate) = ecmascript::typescript_class_or_enum_header(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                    else {
                        continue;
                    };
                    Ok(candidate)
                } else if matches!(
                    input.family,
                    GrammarFamily::JavaScript | GrammarFamily::TypeScript
                ) && let Some(candidate) = jsx::candidate(
                    input.family,
                    capture.node,
                    role,
                    input.source,
                    jsx_complete_source,
                    input.cancellation,
                )? {
                    Ok(candidate)
                } else if input.family == GrammarFamily::Rust
                    && let Some(syntax) = rust_captures.syntax(
                        capture.node,
                        role,
                        input.source,
                        input.cancellation,
                    )?
                {
                    Ok(QueryCandidate {
                        start: capture.node.start_byte(),
                        end: capture.node.end_byte(),
                        role,
                        syntax,
                        required: false,
                        native_depth: 0,
                    })
                } else {
                    candidate_for_capture(
                        input,
                        capture,
                        role,
                        limits.body_nodes,
                        complete_file_input,
                        &mut fsharp_captures,
                        &mut plsql_captures,
                    )
                };
                let candidate = candidate?;
                if fsharp_captures.exhausted()
                    || sas_captures.exhausted()
                    || apex_captures.exhausted()
                    || pascal_captures.exhausted()
                    || common_lisp_captures.exhausted()
                    || scheme_captures.exhausted()
                    || assembly_captures.exhausted()
                    || glsl_captures.exhausted()
                    || hlsl_captures.exhausted()
                    || wgsl_captures.exhausted()
                {
                    let origin = [
                        (fsharp_captures.exhausted(), RefusalOrigin::FsharpCaptures),
                        (sas_captures.exhausted(), RefusalOrigin::SasCaptures),
                        (apex_captures.exhausted(), RefusalOrigin::ApexCaptures),
                        (pascal_captures.exhausted(), RefusalOrigin::PascalCaptures),
                        (
                            common_lisp_captures.exhausted(),
                            RefusalOrigin::CommonLispCaptures,
                        ),
                        (scheme_captures.exhausted(), RefusalOrigin::SchemeCaptures),
                        (
                            assembly_captures.exhausted(),
                            RefusalOrigin::AssemblyCaptures,
                        ),
                        (glsl_captures.exhausted(), RefusalOrigin::GlslCaptures),
                        (hlsl_captures.exhausted(), RefusalOrigin::HlslCaptures),
                        (wgsl_captures.exhausted(), RefusalOrigin::WgslCaptures),
                    ]
                    .into_iter()
                    .find_map(|(exhausted, origin)| exhausted.then_some(origin))
                    .expect("the guarded helper refusal has an origin");
                    refusal = Some(IdentityRefusal::helper(origin));
                    limit = Some(QueryLimit::Capture);
                    break 'query;
                }
                let mut candidate = candidate;
                if input.family == GrammarFamily::TypeScript
                    && capture.node.kind() == "type_alias_declaration"
                    && matches!(role, StructuralRole::Declaration | StructuralRole::Scope)
                {
                    // Automatic semicolon insertion can attach following comments to the alias node.
                    let node = capture.node;
                    for index in (0..node.child_count()).rev() {
                        input.cancellation.check()?;
                        if let Some(child) = u32::try_from(index)
                            .ok()
                            .and_then(|index| node.child(index))
                            && !child.is_extra()
                            && !child.is_missing()
                            && child.start_byte() < child.end_byte()
                        {
                            candidate.end = child.end_byte();
                            break;
                        }
                    }
                }
                if input.family == GrammarFamily::Ruby {
                    let keep = ruby_bindings.refine(
                        capture.node,
                        &mut candidate,
                        input.cancellation,
                        &mut retain,
                    )?;
                    if !keep {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::RubyBindings));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::Ruby
                    && !ruby_formal_receivers.refine(
                        capture.node,
                        &mut candidate,
                        input.cancellation,
                    )?
                {
                    refusal = Some(IdentityRefusal::helper(RefusalOrigin::RubyFormalReceivers));
                    limit = Some(QueryLimit::Capture);
                    break 'query;
                }
                if input.family == GrammarFamily::Nix {
                    let keep = nix_formal_reads.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if nix_formal_reads.exhausted() {
                        refusal = Some(IdentityRefusal::checked_helper(
                            RefusalOrigin::NixFormalReads,
                            nix_formal_reads.initial_work(),
                            nix_formal_reads.remaining_work(),
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                canonicalize_file_root_preamble(
                    &mut candidate,
                    capture.node,
                    input.source,
                    complete_file_input,
                );
                if input.family == GrammarFamily::TypeScript {
                    canonicalize_typescript_file_preamble(
                        &mut candidate,
                        capture.node,
                        input.source,
                        complete_file_input,
                        input.cancellation,
                    )?;
                }
                if input.family == GrammarFamily::PowerShell {
                    let keep = powershell_formals.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if powershell_formals.exhausted() {
                        refusal = Some(IdentityRefusal::checked_helper(
                            RefusalOrigin::PowerShellFormals,
                            powershell_formals.initial_work(),
                            powershell_formals.remaining_work(),
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::C {
                    let decision = c_variables.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if c_variables.exhausted() {
                        refusal = Some(IdentityRefusal::checked_helper(
                            RefusalOrigin::CVariables,
                            limits.captures.min(limits.body_nodes),
                            c_variables.remaining_work(),
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(keep) = decision {
                        if keep {
                            retain(candidate)?;
                        }
                        continue;
                    }
                    let keep = c_formal_reads.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if c_formal_reads.exhausted() {
                        refusal = Some(IdentityRefusal::checked_helper(
                            RefusalOrigin::CFormalReads,
                            limits.captures.min(limits.body_nodes),
                            c_formal_reads.remaining_work(),
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if self.native_family == GrammarFamily::Cuda
                    && matches!(input.family, GrammarFamily::Cpp | GrammarFamily::Cuda)
                {
                    let decision =
                        cuda.refine(capture.node, role, &mut candidate, input.cancellation)?;
                    if cuda.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CudaWritten));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if let Some(keep) = decision {
                        if keep {
                            retain(candidate)?;
                        }
                        continue;
                    }
                }
                if input.family == GrammarFamily::Cpp {
                    let keep = cpp_const_formals.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if cpp_const_formals.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CppConstFormals));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::CSharp {
                    let keep = csharp_formals.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if csharp_formals.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CsharpFormals));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Scala {
                    let keep = scala_formals.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if scala_formals.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::ScalaFormals));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Python {
                    if role == StructuralRole::Reference
                        && capture.node.kind() == "identifier"
                        && python_parameters::is_type_parameter_name(
                            capture.node,
                            input.cancellation,
                        )?
                    {
                        continue;
                    }
                    if role == StructuralRole::Reference
                        && let Some(access) = python_written_effects::lexical_assignment(
                            capture.node,
                            input.cancellation,
                        )?
                    {
                        let formal = python_parameter_reads
                            .certifies_lexical_formal(capture.node, input.cancellation)?;
                        if python_parameter_reads.exhausted() {
                            refusal =
                                Some(IdentityRefusal::helper(RefusalOrigin::PythonParameterReads));
                            limit = Some(QueryLimit::Capture);
                            break 'query;
                        }
                        if formal {
                            if access == python_written_effects::AssignmentAccess::ReadWrite {
                                candidate.syntax = "python.parameter_body";
                                candidate.required = true;
                                retain(candidate)?;
                            }
                            continue;
                        }
                    }
                    let comprehension = python_variables.refine_comprehension(
                        input.tree.root_node(),
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if comprehension.is_none()
                        && role == StructuralRole::Reference
                        && let Some(marker) = python_variables.refine_type_use(
                            input.tree.root_node(),
                            capture.node,
                            &mut candidate,
                            input.cancellation,
                        )?
                    {
                        retain(marker)?;
                        retain(candidate)?;
                        continue;
                    }
                    let keep = match comprehension {
                        Some(keep) => keep,
                        None => python_variables.refine(
                            input.tree.root_node(),
                            capture.node,
                            role,
                            &mut candidate,
                            input.cancellation,
                        )?,
                    };
                    if python_variables.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::PythonModuleVariables,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                    if comprehension.is_some()
                        || matches!(
                            candidate.syntax,
                            "python.attribute_name" | "python.keyword_argument_name"
                        )
                    {
                        retain(candidate)?;
                        continue;
                    }
                    if role == StructuralRole::Call
                        && candidate.syntax == "python.module_call_unavailable"
                        && let Some(markers) = python_variables.written_decorated_call(
                            input.tree.root_node(),
                            capture.node,
                            &mut candidate,
                            input.cancellation,
                        )?
                    {
                        for marker in markers {
                            retain(marker)?;
                        }
                        retain(candidate)?;
                        continue;
                    }
                    if role == StructuralRole::Declaration
                        && let Some(export) = python_variables.written_module_export(
                            input.tree.root_node(),
                            capture.node,
                            candidate,
                            input.cancellation,
                        )?
                    {
                        retain(export)?;
                    }
                    if role == StructuralRole::Call
                        && matches!(
                            candidate.syntax,
                            "python.qualified_call" | "python.computed_callee"
                        )
                    {
                        let method = if candidate.syntax == "python.qualified_call" {
                            let method = python_variables.written_class_call(
                                input.tree.root_node(),
                                capture.node,
                                &mut candidate,
                                input.cancellation,
                            )?;
                            if method.is_some() {
                                method
                            } else {
                                python_variables.written_module_member_call(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?
                            }
                        } else {
                            let origin = python_variables.written_generic_call(
                                input.tree.root_node(),
                                capture.node,
                                &mut candidate,
                                input.cancellation,
                            )?;
                            if origin.is_some() {
                                origin
                            } else {
                                python_variables.written_returned_call(
                                    input.tree.root_node(),
                                    capture.node,
                                    &mut candidate,
                                    input.cancellation,
                                )?
                            }
                        };
                        if python_variables.exhausted() {
                            refusal = Some(IdentityRefusal::helper(
                                RefusalOrigin::PythonModuleVariables,
                            ));
                            limit = Some(QueryLimit::Capture);
                            break 'query;
                        }
                        if let Some(method) = method {
                            retain(method)?;
                            retain(candidate)?;
                            continue;
                        }
                    }
                    if role == StructuralRole::Reference
                        && let Some(syntax) =
                            python_variables::local_value_read_syntax(candidate.syntax)
                    {
                        // Required scans retain the same proven Read as full scans.
                        retain(QueryCandidate {
                            syntax,
                            native_depth: 0,
                            ..candidate
                        })?;
                    }
                    python_parameter_reads.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if python_parameter_reads.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::PythonParameterReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::Python
                    && matches!(role, StructuralRole::Reference | StructuralRole::Call)
                    && !matches!(
                        candidate.syntax,
                        "python.parameter_callee"
                            | "python.local_call_unavailable"
                            | "python.captured_formal_read"
                            | "python.captured_local_read"
                    )
                    && python_module_functions.certified(capture.node, input.cancellation)?
                {
                    if role == StructuralRole::Reference {
                        candidate.syntax = "python.module_function";
                    } else {
                        candidate.syntax = "python.call";
                    }
                    candidate.required = true;
                }
                if input.family == GrammarFamily::Python
                    && role == StructuralRole::Reference
                    && python_import_binding(capture.node)
                {
                    candidate.syntax = "python.import_binding";
                    // This optional provider witness carries no local slot identity.
                    candidate.required = false;
                }
                if input.family == GrammarFamily::Php {
                    let keep = php_this_calls.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if php_this_calls.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::PhpThisCalls));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if keep == Some(false) {
                        continue;
                    }
                    let keep = php_ordinary.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if php_ordinary.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::PhpOrdinaryFunctions));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if keep == Some(false) {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Go {
                    let keep = match go_calls.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )? {
                        Some(keep) => keep,
                        None => go_formal_reads.refine(
                            capture.node,
                            role,
                            &mut candidate,
                            input.cancellation,
                        )?,
                    };
                    if go_calls.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::GoCalls));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if go_formal_reads.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::GoFormalReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Java {
                    java_parameter_reads.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if java_parameter_reads.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::JavaParameterReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::Java {
                    let keep = java_local_receivers.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if java_local_receivers.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::JavaLocalReceivers));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Html {
                    let keep = html_closing_tags.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if html_closing_tags.exhausted() {
                        // Finish ordinary host captures without claiming the
                        // unproved closing-reference/context pair is complete.
                        limit = limit.or(Some(QueryLimit::HtmlClosingTags));
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Bash {
                    if capture.node.kind() == "word"
                        && matches!(
                            role,
                            StructuralRole::Declaration
                                | StructuralRole::Definition
                                | StructuralRole::Signature
                        )
                        && let Some(condition) = capture.node.parent()
                        && condition.kind() == "command"
                        && let Some(scope) = condition.parent()
                        && scope.kind() == "while_statement"
                        && scope.child_by_field_name("condition") == Some(condition)
                    {
                        let input_name = if complete_file_input {
                            bash_reads.pipeline_input(scope, input.cancellation)?
                        } else {
                            None
                        };
                        if bash_reads.exhausted() {
                            refusal = Some(IdentityRefusal::helper(RefusalOrigin::BashReads));
                            limit = Some(QueryLimit::Capture);
                            break 'query;
                        }
                        if input_name != Some(capture.node) {
                            continue;
                        }
                        candidate.required = true;
                        candidate.syntax = match role {
                            StructuralRole::Declaration => "bash.pipeline_input_variable",
                            StructuralRole::Definition => "bash.pipeline_input_name",
                            _ => {
                                candidate.role = StructuralRole::Reference;
                                "bash.pipeline_input_write"
                            }
                        };
                    }
                    if role == StructuralRole::Declaration
                        && capture.node.kind() == "while_statement"
                    {
                        let keep = complete_file_input
                            && bash_reads.pipeline_read_loop(capture.node, input.cancellation)?;
                        if bash_reads.exhausted() {
                            refusal = Some(IdentityRefusal::helper(RefusalOrigin::BashReads));
                            limit = Some(QueryLimit::Capture);
                            break 'query;
                        }
                        if !keep {
                            continue;
                        }
                    }
                    let keep = bash_calls.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if bash_calls.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::BashCalls));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if !keep {
                        continue;
                    }
                }
                if input.family == GrammarFamily::Bash && role == StructuralRole::Reference {
                    if complete_file_input
                        && let Some(binding) =
                            bash_reads.pipeline_load(capture.node, input.cancellation)?
                    {
                        candidate.syntax = binding.read();
                        candidate.required = true;
                    } else if bash_module_references.pipeline_producer_read(
                        input.tree.root_node(),
                        capture.node,
                        input.cancellation,
                    )? {
                        candidate.syntax = "bash.pipeline_module_read";
                        candidate.required = true;
                    } else if let Some(syntax) =
                        bash_reads.syntax(capture.node, input.cancellation)?
                    {
                        candidate.syntax = syntax;
                        candidate.required |= syntax == "bash.default_parameter_read";
                    }
                    if bash_reads.exhausted() || bash_module_references.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::BashReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::JavaScript && role == StructuralRole::Reference {
                    if javascript_default_class_exports
                        .certified(capture.node, input.cancellation)?
                    {
                        candidate.syntax = "javascript.default_class_export";
                        candidate.required = true;
                    }
                    if javascript_default_class_exports.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::JavascriptDefaultClassExports,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    if javascript_method_vars.certified(capture.node, input.cancellation)? {
                        candidate.syntax = "javascript.method_var";
                        candidate.required = true;
                    }
                    if javascript_method_vars.exhausted() {
                        refusal =
                            Some(IdentityRefusal::helper(RefusalOrigin::JavascriptMethodVars));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::JavaScript {
                    javascript_const_receivers.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if javascript_const_receivers.exhausted() {
                        refusal = Some(IdentityRefusal::helper(
                            RefusalOrigin::JavascriptConstReceivers,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if input.family == GrammarFamily::Bash
                    && role == StructuralRole::Signature
                    && capture.node.kind() == "variable_name"
                {
                    let syntax = if complete_file_input
                        && let Some(binding) =
                            bash_reads.pipeline_load(capture.node, input.cancellation)?
                    {
                        Some(binding.reference())
                    } else if complete_file_input
                        && (bash_reads.standalone_assignment_name(capture.node)
                            || bash_reads
                                .pipeline_assignment_name(capture.node, input.cancellation)?)
                    {
                        Some("bash.assignment_write")
                    } else if bash_reads.default_parameter(capture.node) {
                        Some("bash.unproven_module_reference")
                    } else {
                        let syntax = bash_module_references.syntax(
                            input.tree.root_node(),
                            capture.node,
                            input.cancellation,
                        )?;
                        if syntax.is_none()
                            && complete_file_input
                            && bash_reads
                                .default_parameter_fallback(capture.node, input.cancellation)?
                        {
                            Some("bash.unproven_module_reference")
                        } else {
                            syntax
                        }
                    };
                    if bash_reads.exhausted() || bash_module_references.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::BashReads));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    let Some(syntax) = syntax else { continue };
                    candidate.role = StructuralRole::Reference;
                    candidate.syntax = syntax;
                    candidate.required = true;
                }
                if input.family == GrammarFamily::TypeScript {
                    typescript_const.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                    if typescript_const.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::TypescriptConst));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    typescript_computed_keys.refine(
                        capture.node,
                        role,
                        &mut candidate,
                        input.cancellation,
                    )?;
                }
                if complete_file_input
                    && role == StructuralRole::Call
                    && matches!(
                        candidate.syntax,
                        "javascript.unproved_invocation" | "typescript.unproved_invocation"
                    )
                    && let Some(literal) =
                        ecmascript::runtime_import_literal(capture.node, input.cancellation)?
                {
                    let next = capture_count
                        .checked_add(1)
                        .ok_or_else(|| query_failure("query-capture-accounting"))?;
                    if next > limits.captures {
                        refusal = Some(IdentityRefusal::generated_slots(
                            capture_count,
                            limits.captures,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    capture_count = next;
                    retain(QueryCandidate {
                        start: literal.start_byte(),
                        end: literal.end_byte(),
                        role: StructuralRole::Import,
                        syntax: if input.family == GrammarFamily::TypeScript {
                            "typescript.dynamic_import_literal"
                        } else {
                            "javascript.dynamic_import_literal"
                        },
                        required: true,
                        native_depth: native_depth(literal, input.cancellation)?,
                    })?;
                }
                if complete_file_input
                    && role == StructuralRole::Call
                    && matches!(
                        candidate.syntax,
                        "javascript.unproved_invocation" | "typescript.unproved_invocation"
                    )
                    && let Some(callable) =
                        ecmascript::immediately_invoked_callable(capture.node, input.cancellation)?
                {
                    let anonymous = callable.child_by_field_name("name").is_none();
                    let next = capture_count
                        .checked_add(if anonymous { 2 } else { 1 })
                        .ok_or_else(|| query_failure("query-capture-accounting"))?;
                    if next > limits.captures {
                        refusal = Some(IdentityRefusal::generated_slots(
                            capture_count,
                            limits.captures,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    capture_count = next;
                    // This suffix pairs the callee's end with the native callable's start.
                    retain(QueryCandidate {
                        start: callable.start_byte(),
                        role: StructuralRole::Signature,
                        syntax: "ecmascript.immediate_callee_operand",
                        required: true,
                        ..candidate
                    })?;
                    if anonymous {
                        retain(QueryCandidate {
                            start: callable.start_byte(),
                            end: callable.end_byte(),
                            role: StructuralRole::Declaration,
                            syntax: "ecmascript.immediate_function",
                            required: true,
                            ..candidate
                        })?;
                    }
                    candidate.syntax = "ecmascript.immediate_function";
                    candidate.required = true;
                }
                if input.family == GrammarFamily::JavaScript
                    && role == StructuralRole::Call
                    && candidate.syntax == "javascript.unproved_constructor"
                    && local_constructors
                        .as_ref()
                        .is_some_and(|proof| proof.calls.contains_key(&capture.node.start_byte()))
                {
                    candidate.syntax = "javascript.bound_function_constructor";
                    candidate.required = true;
                }
                if input.family == GrammarFamily::TypeScript && role == StructuralRole::Call {
                    if candidate.syntax == "typescript.unproved_constructor" {
                        if let Some(binding) =
                            typescript_calls.direct_constructor(capture.node, input.cancellation)?
                        {
                            candidate.syntax = match binding {
                                typescript_calls::ConstructorBinding::Class => {
                                    "typescript.direct_module_constructor"
                                }
                                typescript_calls::ConstructorBinding::Function => {
                                    "typescript.direct_module_function_constructor"
                                }
                                typescript_calls::ConstructorBinding::BlockClass => {
                                    "typescript.direct_block_constructor"
                                }
                                typescript_calls::ConstructorBinding::BlockFunction => {
                                    "typescript.direct_block_function_constructor"
                                }
                            };
                        }
                    } else if typescript_calls.direct_call(capture.node, input.cancellation)? {
                        candidate.syntax = match typescript_calls
                            .caller(capture.node, input.cancellation)?
                        {
                            typescript_calls::Caller::NamedFunction => {
                                "typescript.direct_module_call"
                            }
                            typescript_calls::Caller::AnonymousFunction => {
                                let next = capture_count
                                    .checked_add(1)
                                    .ok_or_else(|| query_failure("query-capture-accounting"))?;
                                if next > limits.captures {
                                    refusal = Some(IdentityRefusal::generated_slots(
                                        capture_count,
                                        limits.captures,
                                    ));
                                    limit = Some(QueryLimit::Capture);
                                    break 'query;
                                }
                                capture_count = next;
                                // Keep this certificate on the callee span so it cannot change
                                // the ancestry of a parameter or a partially overlapping block.
                                retain(QueryCandidate {
                                    role: StructuralRole::Signature,
                                    syntax: "typescript.runtime_callback",
                                    required: true,
                                    ..candidate
                                })?;
                                "typescript.direct_module_call_site"
                            }
                            typescript_calls::Caller::Site => "typescript.direct_module_call_site",
                        };
                    }
                    if typescript_calls.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::TypescriptCalls));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                let callable_metadata = match (input.family, role) {
                    (
                        GrammarFamily::TypeScript | GrammarFamily::JavaScript,
                        StructuralRole::Call,
                    ) if complete_file_input
                        && capture.node.kind() != "import"
                        && ecmascript::invocation_in_argument_callback(
                            capture.node,
                            input.cancellation,
                        )? =>
                    {
                        Some("ecmascript.argument_callback")
                    }
                    (GrammarFamily::TypeScript, StructuralRole::Scope)
                        if complete_file_input
                            && capture.node.child_by_field_name("name").is_none()
                            && ecmascript::const_callable_initializer(
                                capture.node,
                                input.cancellation,
                            )? =>
                    {
                        Some("typescript.const_callable_owner")
                    }
                    (GrammarFamily::TypeScript, StructuralRole::Scope)
                        if complete_file_input
                            && capture.node.child_by_field_name("name").is_none()
                            && ecmascript::returned_factory_callable(
                                capture.node,
                                input.cancellation,
                            )? =>
                    {
                        Some("typescript.returned_callable_owner")
                    }
                    (GrammarFamily::TypeScript, StructuralRole::Scope)
                        if complete_file_input
                            && capture.node.child_by_field_name("name").is_none()
                            && ecmascript::assigned_callable(capture.node, input.cancellation)? =>
                    {
                        Some("typescript.assigned_callable_owner")
                    }
                    (GrammarFamily::TypeScript, StructuralRole::Scope)
                        if complete_file_input
                            && matches!(
                                capture.node.kind(),
                                "arrow_function" | "function_expression"
                            )
                            && capture.node.child_by_field_name("name").is_none()
                            && !capture.node.has_error() =>
                    {
                        let parent = capture.node.parent();
                        match parent.map(|node| node.kind()) {
                            Some("array") => Some("typescript.array_callable_owner"),
                            Some("arguments")
                                if parent.and_then(|arguments| arguments.parent()).is_some_and(
                                    |call| {
                                        matches!(call.kind(), "call_expression" | "new_expression")
                                            && call.child_by_field_name("arguments") == parent
                                    },
                                ) =>
                            {
                                Some("typescript.argument_callable_owner")
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if let Some(syntax) = callable_metadata {
                    let next = capture_count
                        .checked_add(1)
                        .ok_or_else(|| query_failure("query-capture-accounting"))?;
                    if next > limits.captures {
                        refusal = Some(IdentityRefusal::generated_slots(
                            capture_count,
                            limits.captures,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    capture_count = next;
                    // Keep the callable source witness separate from declaration identity.
                    retain(QueryCandidate {
                        role: StructuralRole::Signature,
                        syntax,
                        required: true,
                        ..candidate
                    })?;
                }
                if input.family == GrammarFamily::C && role == StructuralRole::Call {
                    if c_calls.direct_call(capture.node, input.cancellation)? {
                        candidate.syntax = "c.direct_file_call";
                    }
                    if c_calls.exhausted() {
                        refusal = Some(IdentityRefusal::helper(RefusalOrigin::CCalls));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                }
                if let Some(dialect) = c_dialect
                    && let Some(syntax) = c::macro_syntax(capture.node, role, dialect)
                {
                    candidate.syntax = syntax;
                    candidate.end =
                        c_macro_end.ok_or_else(|| query_failure("query-c-preprocessor-owner"))?;
                }
                if input.family == GrammarFamily::Rust {
                    rust_captures.adjust(capture.node, &mut candidate, input.cancellation)?;
                }
                if input.family == GrammarFamily::Groovy && candidate.syntax == "groovy.field" {
                    candidate.syntax = groovy_members.kind(capture.node, input.cancellation)?;
                }
                if input.family == GrammarFamily::Groovy {
                    if !groovy_callables.adjust(
                        capture.node,
                        &mut candidate,
                        input.source,
                        input.cancellation,
                    )? {
                        continue;
                    }
                    groovy_calls.adjust(capture.node, &mut candidate, input.cancellation)?;
                    groovy::adjust_candidate(
                        capture.node,
                        &mut candidate,
                        input.source,
                        input.cancellation,
                    )?;
                }
                if input.family == GrammarFamily::Groovy
                    && capture.node.kind() == "package_declaration"
                    && matches!(role, StructuralRole::Module | StructuralRole::Scope)
                {
                    if groovy_package == Some(capture.node) {
                        // The package owns the remaining compilation unit, not just
                        // its header. Definition captures keep their written bytes.
                        candidate.end = input.tree.root_node().end_byte();
                        // At byte zero, file and package extents coincide. The
                        // validated package is a direct native child of the file.
                        candidate.native_depth = 1;
                    } else if role == StructuralRole::Scope {
                        candidate.syntax = "groovy.package_ownership_unavailable";
                    }
                }
                if input.family == GrammarFamily::Markdown
                    && role == StructuralRole::Declaration
                    && matches!(capture.node.kind(), "atx_heading" | "setext_heading")
                {
                    candidate.syntax = "markdown.section";
                    candidate.end = markdown::section_end(capture.node, input.cancellation)?;
                }
                if input.family == GrammarFamily::Scala
                    && matches!(role, StructuralRole::Scope | StructuralRole::Declaration)
                    && capture.node.kind() == "package_clause"
                    && capture.node.child_by_field_name("body").is_none()
                {
                    if scala_package_prefix_end.is_some_and(|end| capture.node.end_byte() <= end)
                        && capture.node.parent() == Some(input.tree.root_node())
                    {
                        // Leading unbraced Scala packages wrap the remaining unit,
                        // just like nested explicit packagings (SLS 9). Only the
                        // container expands; written name evidence stays unchanged.
                        candidate.end = input.tree.root_node().end_byte();
                    } else if role == StructuralRole::Scope {
                        candidate.syntax = "scala.unbraced_package_unavailable";
                    }
                }
                if input.family == GrammarFamily::Groovy
                    && role == StructuralRole::Reference
                    && capture.node.kind() == "identifier"
                    && candidate.syntax == "groovy.identifier"
                    && let Some(syntax) = groovy::value_context(capture.node, input.cancellation)?
                {
                    retain(QueryCandidate {
                        role: StructuralRole::Expression,
                        syntax,
                        ..candidate
                    })?;
                }
                if input.family == GrammarFamily::Groovy
                    && role == StructuralRole::Expression
                    && matches!(
                        capture.node.kind(),
                        "method_declaration" | "constructor_declaration"
                    )
                    && candidate.syntax.starts_with("groovy.callable_")
                {
                    retain(QueryCandidate {
                        syntax: groovy::callable_return(
                            capture.node,
                            input.source,
                            input.cancellation,
                        )?,
                        ..candidate
                    })?;
                }
                if input.family == GrammarFamily::TypeScript
                    && candidate.role == StructuralRole::Reference
                    && candidate.syntax == "typescript.identifier"
                    && typescript_assignment_writes::required_reference(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                {
                    candidate.required = true;
                }
                retain(candidate)?;
                if input.family == GrammarFamily::TypeScript
                    && complete_file_input
                    && role == StructuralRole::Declaration
                    && candidate.syntax == "typescript.field"
                    && capture.node.kind() == "public_field_definition"
                    && let Some(name) = capture.node.child_by_field_name("name")
                {
                    let mut cursor = capture.node.walk();
                    for modifier in capture.node.children(&mut cursor) {
                        input.cancellation.check()?;
                        if modifier.start_byte() >= name.start_byte() {
                            break;
                        }
                        if modifier.kind() != "static"
                            || modifier.is_named()
                            || modifier.is_missing()
                            || input.source.get(modifier.byte_range()) != Some(b"static")
                        {
                            continue;
                        }
                        let next = capture_count
                            .checked_add(1)
                            .ok_or_else(|| query_failure("query-capture-accounting"))?;
                        if next > limits.captures {
                            refusal = Some(IdentityRefusal::generated_slots(
                                capture_count,
                                limits.captures,
                            ));
                            limit = Some(QueryLimit::Capture);
                            break 'query;
                        }
                        capture_count = next;
                        retain(QueryCandidate {
                            start: modifier.start_byte(),
                            end: modifier.end_byte(),
                            role: StructuralRole::Signature,
                            syntax: "typescript.static_class_field",
                            required: true,
                            ..candidate
                        })?;
                        break;
                    }
                }
                if input.family == GrammarFamily::TypeScript
                    && complete_file_input
                    && role == StructuralRole::Definition
                    && candidate.syntax == "typescript.identifier"
                    && let Some(parameter) = ecmascript::typescript_parameter_property(
                        capture.node,
                        input.source,
                        input.cancellation,
                    )?
                {
                    let next = capture_count
                        .checked_add(2)
                        .ok_or_else(|| query_failure("query-capture-accounting"))?;
                    if next > limits.captures {
                        refusal = Some(IdentityRefusal::generated_slots(
                            capture_count,
                            limits.captures,
                        ));
                        limit = Some(QueryLimit::Capture);
                        break 'query;
                    }
                    capture_count = next;
                    // The full span records authored context without becoming a
                    // lexical container for the formal's type or initializer.
                    retain(QueryCandidate {
                        start: parameter.start_byte(),
                        end: parameter.end_byte(),
                        role: StructuralRole::Signature,
                        syntax: "typescript.parameter_property_field",
                        required: true,
                        ..candidate
                    })?;
                    retain(QueryCandidate {
                        syntax: "typescript.parameter_property_field",
                        required: true,
                        ..candidate
                    })?;
                }
            }
        }
        drop(matches);
        if callback_cancelled {
            input.cancellation.check()?;
        }
        input.cancellation.check()?;
        let cursor_exceeded = cursor.did_exceed_match_limit();
        if cursor_exceeded && refusal.is_none() {
            refusal = Some(if limit == Some(QueryLimit::Match) {
                IdentityRefusal::yielded_matches(match_count, limits.matches)
            } else {
                IdentityRefusal::cursor()
            });
        }
        if let Some(mut event) = refusal {
            // The legacy counters also charge generated candidates. Keep raw
            // native progress separate and never invent the cursor's peak.
            event.progress(
                native_matches,
                native_captures,
                capture_count.checked_sub(native_captures),
                cursor_exceeded,
            );
            if let Some(witness) = witness {
                *witness = Some(event);
            }
        }
        if cursor_exceeded {
            Ok(Some(QueryLimit::CursorMatch))
        } else {
            Ok(limit)
        }
    }
}

fn identity_scan_limits(max_nodes: usize) -> QueryScanLimits {
    QueryScanLimits {
        matches: max_nodes.saturating_mul(8).min(HARD_MAX_QUERY_MATCHES),
        captures: max_nodes.saturating_mul(8).min(HARD_MAX_QUERY_CAPTURES),
        body_nodes: max_nodes,
    }
}

pub(crate) struct QueryPackRegistry {
    packs: Vec<(GrammarFamily, QueryPackEntry)>,
    typescript_tsx: QueryPackEntry,
    cpp_cuda: QueryPackEntry,
    slang_glsl: QueryPackEntry,
}

struct QueryPackEntry {
    family: GrammarFamily,
    native: GrammarFamily,
    source: &'static str,
    compiled: OnceLock<Result<QueryPack, GrammarFamily>>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum QueryPackError {
    #[error("query pack is missing for {family:?} with native grammar {native:?}")]
    Missing {
        family: GrammarFamily,
        native: GrammarFamily,
    },
    #[error("query compilation failed for {family:?} with native grammar {native:?}")]
    Compilation {
        family: GrammarFamily,
        native: GrammarFamily,
    },
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

impl From<QueryPackError> for AdapterError {
    fn from(error: QueryPackError) -> Self {
        error.into_adapter_error("query-pack-missing")
    }
}

impl QueryPackError {
    pub(crate) fn into_adapter_error(self, missing_code: &'static str) -> AdapterError {
        match self {
            Self::Missing { .. } => query_failure(missing_code),
            Self::Compilation { .. } => query_failure("query-pack-compile"),
            Self::Cancelled(cancelled) => cancelled.into(),
        }
    }
}

impl QueryPackEntry {
    const fn new(family: GrammarFamily, native: GrammarFamily, source: &'static str) -> Self {
        Self {
            family,
            native,
            source,
            compiled: OnceLock::new(),
        }
    }

    fn load(&self, cancellation: &Cancellation) -> Result<&QueryPack, QueryPackError> {
        self.load_with(cancellation, || {
            if self.family == self.native {
                QueryPack::compile(self.family, self.source)
            } else {
                QueryPack::compile_native(self.family, self.native, self.source)
            }
        })
    }

    fn load_with(
        &self,
        cancellation: &Cancellation,
        initialize: impl FnOnce() -> Result<QueryPack, GrammarFamily>,
    ) -> Result<&QueryPack, QueryPackError> {
        cancellation.check()?;
        // Query compilation is native, non-preemptible work. A caller cancelled
        // while compiling or waiting must not consume the result; only the
        // immutable built-in query is retained for other callers.
        let compiled = self.compiled.get_or_init(initialize);
        cancellation.check()?;
        compiled.as_ref().map_err(|_| QueryPackError::Compilation {
            family: self.family,
            native: self.native,
        })
    }
}

fn query_failure(code: &'static str) -> AdapterError {
    AdapterError::ProviderFailed {
        code: DiagnosticCode::new(code).expect("built-in query failure code is valid"),
    }
}

fn identity_scan_limit(
    limit: QueryLimit,
    maximum_matches: usize,
    maximum_captures: usize,
) -> AdapterError {
    let maximum = match limit {
        QueryLimit::Match => maximum_matches,
        QueryLimit::Capture => maximum_captures,
        QueryLimit::CursorMatch => usize::try_from(QUERY_CURSOR_MATCH_LIMIT).unwrap_or(usize::MAX),
        QueryLimit::Fact => 0,
        QueryLimit::HtmlClosingTags => {
            return IdentityRefusal::helper(RefusalOrigin::HtmlClosingTags).error();
        }
    };
    AdapterError::Sink(SinkError::StreamLimit {
        resource: ResourceKind::Records,
        observed: maximum.saturating_add(1),
        limit: maximum,
    })
}

fn push_candidate_fallible(
    candidates: &mut Vec<QueryCandidate>,
    candidate: QueryCandidate,
    maximum: usize,
) -> Result<(), AdapterError> {
    if candidates.len() >= maximum {
        return Err(AdapterError::Sink(SinkError::StreamLimit {
            resource: ResourceKind::Records,
            observed: candidates.len().saturating_add(1),
            limit: maximum,
        }));
    }
    if candidates.len() == candidates.capacity() {
        let remaining = maximum.saturating_sub(candidates.len());
        candidates
            .try_reserve_exact(remaining.min(4096))
            .map_err(|_| AdapterError::Sink(SinkError::AllocationFailed))?;
    }
    candidates.push(candidate);
    Ok(())
}

fn canonicalize_file_root_preamble(
    candidate: &mut QueryCandidate,
    node: tree_sitter::Node<'_>,
    source: &[u8],
    complete_file_input: bool,
) {
    if complete_file_input
        && node.parent().is_none()
        && !node.is_error()
        && !node.is_missing()
        && !node.has_error()
        && (matches!(
            candidate.role,
            StructuralRole::Root | StructuralRole::Module | StructuralRole::Scope
        ) || candidate.role == StructuralRole::Signature
            && candidate.syntax == "rust.proof_context")
        && source.starts_with(b"\xef\xbb\xbf")
        && node.start_byte() == 3
        && node.end_byte() == source.len()
        && candidate.start == node.start_byte()
        && candidate.end == node.end_byte()
    {
        // A known BOM belongs to the complete file envelope, not its declarations.
        candidate.start = 0;
    }
}

fn canonicalize_typescript_file_preamble(
    candidate: &mut QueryCandidate,
    node: tree_sitter::Node<'_>,
    source: &[u8],
    complete_file_input: bool,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    cancellation.check()?;
    if !complete_file_input
        || node.parent().is_some()
        || node.is_error()
        || node.is_missing()
        || node.has_error()
        || !matches!(
            candidate.role,
            StructuralRole::Root | StructuralRole::Module | StructuralRole::Scope
        )
        || node.end_byte() != source.len()
        || candidate.start != node.start_byte()
        || candidate.end != node.end_byte()
    {
        return Ok(());
    }
    let Some(preamble) = source.get(..node.start_byte()) else {
        return Ok(());
    };
    let preamble = preamble.strip_prefix(b"\xef\xbb\xbf").unwrap_or(preamble);
    for chunk in preamble.chunks(256) {
        cancellation.check()?;
        if !chunk.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
    }
    // Complete TypeScript file envelopes include verified trivia, while
    // declarations and their original physical byte extents stay unchanged.
    candidate.start = 0;
    Ok(())
}

fn cpp_namespace_name_component(
    mut node: tree_sitter::Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if node.kind() != "namespace_identifier" {
        return Ok(false);
    }
    loop {
        cancellation.check()?;
        let Some(parent) = node.parent() else {
            return Ok(false);
        };
        match parent.kind() {
            "nested_namespace_specifier" => node = parent,
            "namespace_definition" => {
                return Ok(parent.child_by_field_name("name") == Some(node));
            }
            _ => return Ok(false),
        }
    }
}

fn cpp_anonymous_namespace(
    node: tree_sitter::Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if node.kind() != "namespace_definition"
        || node.is_error()
        || node.is_missing()
        || node.child_by_field_name("name").is_some()
    {
        return Ok(false);
    }
    let Some(body) = node.child_by_field_name("body") else {
        return Ok(false);
    };
    let Some(last_child) = body
        .child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
    else {
        return Ok(false);
    };
    if body.kind() != "declaration_list"
        || body.is_missing()
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child(last_child)
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
    {
        return Ok(false);
    }
    // Body recovery does not invalidate a complete unnamed namespace header.
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        cancellation.check()?;
        if child != body
            && (child.end_byte() > body.start_byte() || child.is_missing() || child.has_error())
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn candidate_for_capture(
    input: QueryInput<'_>,
    capture: QueryCapture<'_>,
    role: StructuralRole,
    maximum_nodes: usize,
    complete_file_input: bool,
    fsharp_captures: &mut fsharp::CaptureCache,
    plsql_captures: &mut plsql::CaptureCache,
) -> Result<QueryCandidate, AdapterError> {
    let QueryInput {
        family,
        source,
        cancellation,
        ..
    } = input;
    if family == GrammarFamily::Sql
        && role == StructuralRole::Signature
        && sql::recovered_body(capture.node, cancellation)?
    {
        return Ok(QueryCandidate {
            start: capture.node.start_byte(),
            end: capture.node.end_byte(),
            role,
            syntax: "sql.recovered_body",
            required: true,
            native_depth: 0,
        });
    }
    if family == GrammarFamily::ObjectiveC
        && let Some(candidate) = objective_c::unavailable_declarator(capture.node, role)
    {
        return Ok(candidate);
    }
    if family == GrammarFamily::Graphql {
        return graphql::candidate(capture.node, role, source, cancellation);
    }
    if family == GrammarFamily::Capnp {
        return capnp::candidate(capture.node, role, source, cancellation);
    }
    if family == GrammarFamily::PlSql {
        return plsql::candidate(capture.node, role, source, cancellation, plsql_captures);
    }
    if family == GrammarFamily::Fortran {
        return fortran::candidate(capture.node, role, source, cancellation);
    }
    if family.is_classic_basic()
        && role == StructuralRole::Reference
        && let Some(range) = vba::qualified_pointer_range(capture.node, source, cancellation)?
    {
        return Ok(QueryCandidate {
            start: range.start,
            end: range.end,
            role,
            syntax: "vba.qualified_procedure_pointer",
            required: false,
            native_depth: 0,
        });
    }
    if family == GrammarFamily::Yaml {
        return yaml::candidate(capture.node, role);
    }
    if family == GrammarFamily::Html
        && role == StructuralRole::Signature
        && capture.node.kind() == "tag_name"
        && capture
            .node
            .parent()
            .is_some_and(|parent| parent.kind() == "start_tag")
    {
        let owner = capture
            .node
            .parent()
            .and_then(|tag| tag.parent())
            .filter(|node| node.kind() == "element")
            .ok_or_else(|| query_failure("query-html-context-owner"))?;
        let name = capture
            .node
            .utf8_text(source)
            .map_err(|_| query_failure("query-html-context-name"))?;
        let syntax = if name.eq_ignore_ascii_case("noscript") {
            "html.scripting_context"
        } else if name.eq_ignore_ascii_case("svg") || name.eq_ignore_ascii_case("math") {
            "html.foreign_context"
        } else {
            return Err(query_failure("query-html-context-kind"));
        };
        return Ok(QueryCandidate {
            start: owner.start_byte(),
            end: owner.end_byte(),
            role,
            syntax,
            required: false,
            native_depth: 0,
        });
    }
    // These roles identify reviewed grammar fields rather than the many
    // concrete node kinds accepted by a grammar's shared node rules.
    let syntax = match role {
        StructuralRole::Module
            if family == GrammarFamily::Cpp
                && cpp_anonymous_namespace(capture.node, cancellation)? =>
        {
            "cpp.anonymous_namespace"
        }
        StructuralRole::Signature
            if family == GrammarFamily::Bash && capture.node.kind() == "command" =>
        {
            "bash.direct_wrapper_context"
        }
        StructuralRole::Signature
            if matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::TypeScript
            ) =>
        {
            ecmascript::binding_signature_syntax(family, capture.node)
                .or(ecmascript::import_signature_syntax(family, capture.node))
                .or(ecmascript::export_signature_syntax(
                    family,
                    capture.node,
                    cancellation,
                )?)
                .or_else(|| canonical_syntax(family, capture.node.kind()))
                .ok_or_else(|| query_failure("query-node-kind"))?
        }
        StructuralRole::Reference
            if matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::TypeScript
            ) =>
        {
            if let Some(syntax) =
                ecmascript::qualified_reference_syntax(family, capture.node, cancellation)?
            {
                syntax
            } else if family == GrammarFamily::TypeScript
                && capture
                    .node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "type_query")
            {
                "typescript.type_query_value"
            } else if let Some(syntax) =
                ecmascript::export_reference_syntax(family, capture.node, source, cancellation)?
            {
                syntax
            } else if ecmascript::is_foreign_import_name(capture.node) {
                if family == GrammarFamily::TypeScript {
                    "typescript.import_name"
                } else {
                    "javascript.import_name"
                }
            } else {
                canonical_syntax(family, capture.node.kind())
                    .ok_or_else(|| query_failure("query-node-kind"))?
            }
        }
        StructuralRole::Scope
            if family == GrammarFamily::PowerShell
                && capture.node.kind() == "key_expression"
                && !powershell::is_literal_key(capture.node) =>
        {
            "powershell.dynamic_key"
        }
        StructuralRole::Declaration
            if family == GrammarFamily::Python && capture.node.kind() == "identifier" =>
        {
            "python.parameter"
        }
        StructuralRole::Signature
            if family == GrammarFamily::Python && python_class_base_argument(capture.node) =>
        {
            "python.class_base"
        }
        StructuralRole::Signature
            if family == GrammarFamily::Python && capture.node.kind() == "class_definition" =>
        {
            let custom_class = capture
                .node
                .child_by_field_name("superclasses")
                .is_some_and(|bases| {
                    let mut cursor = bases.walk();
                    bases
                        .named_children(&mut cursor)
                        .any(|base| base.kind() == "keyword_argument")
                });
            if custom_class {
                "python.class_with_keywords"
            } else {
                "python.plain_class"
            }
        }
        StructuralRole::ScopeType if family == GrammarFamily::Python => {
            match capture.node.parent().map(|node| node.kind()) {
                Some("function_definition") => "python.function_body",
                Some("class_definition") => "python.class_body",
                Some("lambda") => "python.lambda_body",
                Some("for_in_clause") => "python.first_comprehension_iterable",
                _ => return Err(query_failure("python-scope-body-parent-unavailable")),
            }
        }
        StructuralRole::Definition
            if family == GrammarFamily::Python && capture.node.kind() == "for" =>
        {
            capture
                .node
                .parent()
                .and_then(|clause| clause.parent())
                .and_then(|owner| canonical_syntax(family, owner.kind()))
                .ok_or_else(|| query_failure("python-comprehension-for-owner-unavailable"))?
        }
        StructuralRole::Declaration
            if family == GrammarFamily::Php && capture.node.kind() == "method_declaration" =>
        {
            if is_php_named_class_constructor(capture.node, source) {
                "php.constructor"
            } else {
                "php.method"
            }
        }
        StructuralRole::Declaration if family == GrammarFamily::PowerShell => {
            powershell::declaration_syntax(capture.node, source)
                .ok_or_else(|| query_failure("query-powershell-declaration-kind"))?
        }
        StructuralRole::Declaration
            if matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::TypeScript
            ) && matches!(
                capture.node.kind(),
                "identifier" | "shorthand_property_identifier_pattern"
            ) =>
        {
            let binding = ecmascript::binding_kind(capture.node, cancellation)?
                .ok_or_else(|| query_failure("query-ecmascript-binding-kind"))?;
            match (family == GrammarFamily::TypeScript, binding) {
                (true, ecmascript::BindingKind::Parameter) => "typescript.parameter",
                (false, ecmascript::BindingKind::Parameter) => "javascript.parameter",
                (true, ecmascript::BindingKind::Variable) => "typescript.variable",
                (false, ecmascript::BindingKind::Variable) => "javascript.variable",
                (true, ecmascript::BindingKind::Import { type_only: false }) => {
                    "typescript.import_binding"
                }
                (false, ecmascript::BindingKind::Import { type_only: false }) => {
                    "javascript.import_binding"
                }
                (true, ecmascript::BindingKind::Import { type_only: true }) => {
                    "typescript.type_import_binding"
                }
                (false, ecmascript::BindingKind::Import { type_only: true }) => {
                    "javascript.type_import_binding"
                }
            }
        }
        StructuralRole::Declaration
            if matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::TypeScript
            ) && matches!(
                capture.node.kind(),
                "function_expression" | "generator_function"
            ) =>
        {
            if family == GrammarFamily::TypeScript {
                "typescript.function"
            } else {
                "javascript.function"
            }
        }
        _ if family == GrammarFamily::Groovy => {
            groovy::syntax(capture.node, role).ok_or_else(|| query_failure("query-groovy-kind"))?
        }
        _ if family.is_classic_basic() => {
            if role == StructuralRole::Expression {
                if capture.node.kind() == "assignment_statement" {
                    "vba.implicit_comparison_statement"
                } else {
                    vba::declared_visibility(capture.node, source, cancellation)?
                }
            } else if role == StructuralRole::Module
                && capture.node.kind() == "source_file"
                && vba::class_header(capture.node, source, cancellation)?.is_some()
            {
                "vba.class"
            } else if role == StructuralRole::Reference && capture.node.kind() == "type_expression"
            {
                vba::implemented_type_syntax(capture.node, source, cancellation)?
            } else if role == StructuralRole::Reference
                && matches!(
                    capture.node.kind(),
                    "identifier"
                        | "bang_identifier"
                        | "line_number_literal"
                        | "dotted_type_expression"
                )
            {
                vba::reference_syntax(capture.node, source, cancellation)?
            } else if role == StructuralRole::Reference
                && matches!(
                    capture.node.kind(),
                    "qualified_member_expression" | "implicit_member_expression"
                )
            {
                vba::member_syntax(capture.node, source, cancellation)?
            } else {
                vba::syntax(capture.node, role).ok_or_else(|| query_failure("query-vba-kind"))?
            }
        }
        _ if family == GrammarFamily::Perl => {
            perl::syntax(capture.node, role, source, cancellation)?
                .ok_or_else(|| query_failure("query-perl-kind"))?
        }
        _ if family == GrammarFamily::Matlab => {
            matlab::syntax(capture.node, role, source, cancellation)?
                .ok_or_else(|| query_failure("query-matlab-kind"))?
        }
        _ if family == GrammarFamily::Nix => nix::syntax(capture.node, role, source, cancellation)?
            .ok_or_else(|| query_failure("query-nix-kind"))?,
        _ if family == GrammarFamily::Haskell => {
            haskell::syntax(capture.node, role, source, cancellation)?
                .ok_or_else(|| query_failure("query-haskell-kind"))?
        }
        _ if matches!(
            family,
            GrammarFamily::FSharp | GrammarFamily::FSharpSignature
        ) =>
        {
            fsharp::syntax(capture.node, role, source, cancellation, fsharp_captures)?
                .ok_or_else(|| query_failure("query-fsharp-kind"))?
        }
        _ if matches!(family, GrammarFamily::CobolFixed | GrammarFamily::CobolFree) => {
            cobol::syntax(capture.node, role).ok_or_else(|| query_failure("query-cobol-kind"))?
        }
        _ if family == GrammarFamily::ObjectiveC => objective_c::capture_syntax(capture.node, role)
            .ok_or_else(|| query_failure("query-objective-c-kind"))?,
        StructuralRole::Declaration if family == GrammarFamily::Dart => {
            dart::declaration_syntax(capture.node)
                .ok_or_else(|| query_failure("query-dart-declaration-kind"))?
        }
        StructuralRole::Scope | StructuralRole::Signature
            if family == GrammarFamily::Scala
                && capture.node.kind() == "given_definition"
                && capture.node.child_by_field_name("name").is_none() =>
        {
            "scala.anonymous_given"
        }
        StructuralRole::Declaration if family == GrammarFamily::Scala => {
            scala::declaration_syntax(capture.node, source)
                .ok_or_else(|| query_failure("query-scala-declaration-kind"))?
        }
        StructuralRole::Declaration
            if family == GrammarFamily::Solidity
                && capture.node.kind() == "state_variable_declaration" =>
        {
            let mut cursor = capture.node.walk();
            if capture
                .node
                .children(&mut cursor)
                .any(|child| child.kind() == "constant")
            {
                "solidity.constant"
            } else {
                "solidity.field"
            }
        }
        StructuralRole::Declaration
            if family == GrammarFamily::CSharp
                && capture.node.kind() == "variable_declarator"
                && capture
                    .node
                    .parent()
                    .filter(|node| node.kind() == "variable_declaration")
                    .and_then(|node| node.parent())
                    .is_some_and(|node| node.kind() == "field_declaration") =>
        {
            "csharp.field"
        }
        StructuralRole::Declaration if family == GrammarFamily::R => {
            r::declaration(capture.node, source)
                .ok_or_else(|| query_failure("query-r-declaration-kind"))?
                .syntax
        }
        StructuralRole::Signature if family == GrammarFamily::R => "r.function_header",
        StructuralRole::Definition if family == GrammarFamily::Ron => "ron.key",
        StructuralRole::Scope if family == GrammarFamily::Ron => {
            match capture.node.parent().map(|node| node.kind()) {
                Some("array") => "ron.array_element",
                Some("tuple") => "ron.tuple_element",
                Some("source_file") => "ron.document_value",
                _ => canonical_syntax(family, capture.node.kind())
                    .ok_or_else(|| query_failure("query-ron-scope-kind"))?,
            }
        }

        StructuralRole::Scope if family == GrammarFamily::Toml => {
            if capture
                .node
                .parent()
                .is_some_and(|node| node.kind() == "array")
            {
                "toml.array_element"
            } else {
                canonical_syntax(family, capture.node.kind())
                    .ok_or_else(|| query_failure("query-toml-scope-kind"))?
            }
        }
        StructuralRole::Scope if family.is_json() => {
            match capture.node.parent().map(|node| node.kind()) {
                Some("array") if family == GrammarFamily::Jsonc => "jsonc.array_element",
                Some("document") if family == GrammarFamily::Jsonc => "jsonc.document_value",
                Some("array") => "json.array_element",
                Some("document") => "json.document_value",
                _ => canonical_syntax(family, capture.node.kind())
                    .ok_or_else(|| query_failure("query-json-scope-kind"))?,
            }
        }
        StructuralRole::ScopeTrait if family == GrammarFamily::Swift => "swift.extension_target",
        StructuralRole::ScopeType if family == GrammarFamily::Swift => "swift.extension_header",
        StructuralRole::ScopeType if family == GrammarFamily::Css => "css.context_header",
        StructuralRole::ScopeType
            if family == GrammarFamily::TypeScript
                && capture.node.kind() == "formal_parameters" =>
        {
            match capture.node.parent().map(|parent| parent.kind()) {
                Some("function_type") => "typescript.function_type_formals",
                Some("call_signature") => "typescript.call_signature_formals",
                Some("construct_signature") => "typescript.construct_signature_formals",
                _ => return Err(query_failure("query-typescript-signature-parameters")),
            }
        }
        StructuralRole::ScopeType
            if family == GrammarFamily::TypeScript
                && ecmascript::index_signature_for_name(capture.node).is_some() =>
        {
            "typescript.index_signature_parameter"
        }
        StructuralRole::Scope
            if family == GrammarFamily::TypeScript
                && capture.node.kind() == "index_signature"
                && capture.node.child_by_field_name("name").is_some() =>
        {
            "typescript.index_signature"
        }
        _ if family == GrammarFamily::Swift && capture.node.kind() == "class_declaration" => {
            match capture
                .node
                .child_by_field_name("declaration_kind")
                .map(|node| node.kind())
            {
                Some("class") => "swift.class",
                Some("struct") => "swift.struct",
                Some("actor") => "swift.actor",
                Some("enum") => "swift.enum",
                Some("extension") => "swift.extension",
                _ => return Err(query_failure("query-swift-type-kind")),
            }
        }
        StructuralRole::Declaration if family == GrammarFamily::Swift => {
            match capture.node.kind() {
                "pattern" => {
                    let owner = capture.node.parent().and_then(|node| node.parent());
                    if owner.is_some_and(|node| {
                        matches!(
                            node.kind(),
                            "class_body" | "enum_class_body" | "protocol_body"
                        )
                    }) {
                        "swift.property"
                    } else {
                        "swift.variable"
                    }
                }
                "simple_identifier" => {
                    if capture
                        .node
                        .next_named_sibling()
                        .is_some_and(|node| node.kind() == "enum_type_parameters")
                    {
                        "swift.constructor"
                    } else {
                        "swift.constant"
                    }
                }
                kind => canonical_syntax(family, kind)
                    .ok_or_else(|| query_failure("query-swift-declaration-kind"))?,
            }
        }
        StructuralRole::Declaration if family == GrammarFamily::Lua => {
            lua_declaration_syntax(capture.node, source)
                .ok_or_else(|| query_failure("query-lua-declaration-kind"))?
        }
        StructuralRole::Declaration if family == GrammarFamily::Ruby => match capture.node.kind() {
            "assignment" => match capture
                .node
                .child_by_field_name("left")
                .map(|node| node.kind())
            {
                Some("constant" | "scope_resolution") => "ruby.constant",
                Some("instance_variable" | "class_variable") => "ruby.field",
                _ => "ruby.variable",
            },
            "identifier" => "ruby.parameter",
            kind => canonical_syntax(family, kind)
                .ok_or_else(|| query_failure("query-ruby-declaration-kind"))?,
        },
        StructuralRole::Declaration
            if family == GrammarFamily::C && is_c_function_prototype(capture.node) =>
        {
            "c.function"
        }
        StructuralRole::Declaration
            if family == GrammarFamily::Cpp
                && complete_file_input
                && is_cpp_function_prototype(capture.node, maximum_nodes, cancellation)? =>
        {
            "cpp.function"
        }
        StructuralRole::ScopeTrait => "rust.impl_trait",
        StructuralRole::ScopeType => "rust.impl_type",
        StructuralRole::TestAttribute => match family {
            GrammarFamily::Rust => "rust.test_attribute",
            GrammarFamily::Java => "java.test_attribute",
            GrammarFamily::Cpp => "cpp.test_attribute",
            GrammarFamily::Cuda => "cuda.test_attribute",
            _ => return Err(query_failure("query-test-attribute-family")),
        },
        StructuralRole::ScopedCall => "rust.scoped_call",
        StructuralRole::CallName => match family {
            GrammarFamily::C => "c.call_name",
            GrammarFamily::Cpp => "cpp.call_name",
            GrammarFamily::Cuda => "cuda.call_name",
            GrammarFamily::CSharp => "csharp.call_name",
            GrammarFamily::Go => "go.call_name",
            GrammarFamily::Java => "java.call_name",
            GrammarFamily::Php => "php.call_name",
            GrammarFamily::Lua => "lua.call_name",
            GrammarFamily::Ruby => "ruby.call_name",
            GrammarFamily::Bash => "bash.call_name",
            GrammarFamily::R => "r.call_name",
            GrammarFamily::Solidity => "solidity.call_name",
            GrammarFamily::Scala => "scala.call_name",
            GrammarFamily::Dart => "dart.call_name",
            GrammarFamily::PowerShell => "powershell.call_name",
            GrammarFamily::Fortran => "fortran.subroutine_name",
            _ => return Err(query_failure("query-call-name-family")),
        },
        StructuralRole::Call => match family {
            GrammarFamily::Erb => return Err(query_failure("query-erb-call-unproven")),
            GrammarFamily::Nushell => return Err(query_failure("query-nu-call-unproven")),
            GrammarFamily::Clojure => return Err(query_failure("query-clojure-unproven-call")),
            GrammarFamily::Racket => return Err(query_failure("query-racket-unproven-call")),
            GrammarFamily::Graphql => return Err(query_failure("query-graphql-unproven-call")),
            GrammarFamily::Elixir => return Err(query_failure("query-elixir-unproven-call")),
            GrammarFamily::Protobuf => return Err(query_failure("query-protobuf-unproven-call")),
            GrammarFamily::Thrift => return Err(query_failure("query-thrift-unproven-call")),
            GrammarFamily::Capnp => return Err(query_failure("query-capnp-unproven-call")),
            GrammarFamily::Rust => "rust.call",
            GrammarFamily::Python => match capture.node.kind() {
                "identifier" => "python.call",
                "attribute" => "python.qualified_call",
                _ => "python.computed_callee",
            },
            GrammarFamily::JavaScript => ecmascript::invocation_syntax(family, capture.node)
                .ok_or_else(|| query_failure("query-ecmascript-invocation-field"))?,
            GrammarFamily::Java => "java.call",
            GrammarFamily::Apex => return Err(query_failure("query-apex-unproven-call")),
            GrammarFamily::Go => "go.call",
            GrammarFamily::TypeScript => ecmascript::invocation_syntax(family, capture.node)
                .ok_or_else(|| query_failure("query-ecmascript-invocation-field"))?,
            GrammarFamily::C => "c.call",
            GrammarFamily::Cpp => "cpp.call",
            GrammarFamily::Cuda => "cuda.call",
            GrammarFamily::CSharp => "csharp.call",
            GrammarFamily::Kotlin => "kotlin.call",
            GrammarFamily::Php => "php.call",
            GrammarFamily::Lua => "lua.call",
            GrammarFamily::Ruby => "ruby.call",
            GrammarFamily::Swift => "swift.call",
            GrammarFamily::Bash => "bash.call",
            GrammarFamily::R => r::call_syntax(capture.node),
            GrammarFamily::Solidity => "solidity.call",
            GrammarFamily::Scala => "scala.call",
            GrammarFamily::Dart => "dart.call",
            GrammarFamily::PowerShell => "powershell.call",
            GrammarFamily::Fortran => "fortran.explicit_subroutine",
            GrammarFamily::PlSql => return Err(query_failure("query-plsql-unproven-call")),
            GrammarFamily::Sas => return Err(query_failure("query-sas-unproven-call")),
            GrammarFamily::Assembly => return Err(query_failure("query-assembly-unproven-call")),
            GrammarFamily::Glsl => return Err(query_failure("query-glsl-unproven-call")),
            GrammarFamily::Hlsl => return Err(query_failure("query-hlsl-unproven-call")),
            GrammarFamily::Wgsl => return Err(query_failure("query-wgsl-unproven-call")),
            GrammarFamily::Wesl => return Err(query_failure("query-wesl-unproven-call")),
            GrammarFamily::Sparql => return Err(query_failure("query-sparql-unproven-call")),
            GrammarFamily::N3 => return Err(query_failure("query-n3-unproven-call")),
            GrammarFamily::Dql => return Err(query_failure("query-dql-unproven-call")),
            GrammarFamily::NTriples => return Err(query_failure("query-ntriples-unproven-call")),
            GrammarFamily::NQuads => return Err(query_failure("query-nquads-unproven-call")),
            GrammarFamily::NQuadsDgraph => {
                return Err(query_failure("query-nquads-dgraph-unproven-call"));
            }
            GrammarFamily::Trig => return Err(query_failure("query-trig-unproven-call")),
            GrammarFamily::Turtle => return Err(query_failure("query-turtle-unproven-call")),
            GrammarFamily::TypeSpec => return Err(query_failure("query-typespec-unproven-call")),
            GrammarFamily::Xml | GrammarFamily::Dtd => {
                return Err(query_failure("query-xml-unproven-call"));
            }
            GrammarFamily::CMake => return Err(query_failure("query-cmake-unproven-call")),
            GrammarFamily::Coq => return Err(query_failure("query-coq-unproven-call")),
            GrammarFamily::Julia => return Err(query_failure("query-julia-unproven-call")),
            GrammarFamily::Eiffel => return Err(query_failure("query-eiffel-unproven-call")),
            GrammarFamily::V => return Err(query_failure("query-v-unproven-call")),
            GrammarFamily::Vhdl => return Err(query_failure("query-vhdl-unproven-call")),
            GrammarFamily::Hcl => return Err(query_failure("query-hcl-unproven-call")),
            GrammarFamily::JsonSchema => {
                return Err(query_failure("query-json-schema-unproven-call"));
            }
            GrammarFamily::Chapel => {
                return Err(query_failure("query-chapel-overload-proof-required"));
            }
            GrammarFamily::Dockerfile => {
                return Err(query_failure("query-dockerfile-call-unproven"));
            }
            GrammarFamily::Idris => {
                return Err(query_failure("query-idris-application-call-unqualified"));
            }
            GrammarFamily::Sed => return Err(query_failure("query-sed-call-unimplemented")),
            GrammarFamily::Wolfram => return Err(query_failure("query-wolfram-call-unproven")),
            GrammarFamily::Pug => return Err(query_failure("query-pug-call-unproven")),
            GrammarFamily::Liquid => return Err(query_failure("query-liquid-call-unproven")),
            GrammarFamily::Handlebars => {
                return Err(query_failure("query-handlebars-call-unproven"));
            }
            GrammarFamily::Lean => return Err(query_failure("query-lean-call-unproven")),
            GrammarFamily::Coffeescript => {
                return Err(query_failure("query-coffeescript-call-unproven"));
            }
            GrammarFamily::Meson => return Err(query_failure("query-meson-call-unproven")),
            GrammarFamily::Gdscript => return Err(query_failure("query-gdscript-call-unproven")),
            GrammarFamily::Starlark => return Err(query_failure("query-starlark-unproven-call")),
            GrammarFamily::Jsonnet => return Err(query_failure("query-jsonnet-unproven-call")),
            GrammarFamily::Llvm => return Err(query_failure("query-llvm-unproven-call")),
            GrammarFamily::Q => return Err(query_failure("query-q-unproven-call")),
            GrammarFamily::Qsharp => {
                return Err(query_failure("query-qsharp-native-call-required"));
            }
            GrammarFamily::StandardMl | GrammarFamily::Wat => {
                return Err(query_failure("query-sml-wat-native-call-required"));
            }
            GrammarFamily::Mojo => return Err(query_failure("query-mojo-native-call-required")),
            GrammarFamily::Haxe => return Err(query_failure("query-haxe-native-call-required")),
            GrammarFamily::Qml => return Err(query_failure("query-qml-native-call-required")),
            GrammarFamily::Ring => return Err(query_failure("query-ring-unproven-call")),
            GrammarFamily::Hare => return Err(query_failure("query-hare-native-call-required")),
            GrammarFamily::Modelica => return Err(query_failure("query-modelica-unproven-call")),
            GrammarFamily::D => return Err(query_failure("query-d-unproven-call")),
            GrammarFamily::Cue => return Err(query_failure("query-cue-unproven-call")),
            GrammarFamily::Ada => return Err(query_failure("query-ada-unproven-call")),
            GrammarFamily::Zig => return Err(query_failure("query-zig-unproven-call")),
            GrammarFamily::Crystal => return Err(query_failure("query-crystal-unproven-call")),
            GrammarFamily::Pony => return Err(query_failure("query-pony-unproven-call")),
            GrammarFamily::Fish => return Err(query_failure("query-fish-unproven-call")),
            GrammarFamily::Nim => return Err(query_failure("query-nim-unproven-call")),
            GrammarFamily::Verilog | GrammarFamily::SystemVerilog => {
                return Err(query_failure("query-hdl-unproven-call"));
            }
            GrammarFamily::Pascal => return Err(query_failure("query-pascal-unproven-call")),
            GrammarFamily::CommonLisp => {
                return Err(query_failure("query-common-lisp-unproven-call"));
            }
            GrammarFamily::Scheme => return Err(query_failure("query-scheme-unproven-call")),
            GrammarFamily::Ocaml | GrammarFamily::OcamlInterface => {
                return Err(query_failure("query-ocaml-unproven-call"));
            }
            GrammarFamily::Css => return Err(query_failure("query-css-call-kind")),
            GrammarFamily::Json | GrammarFamily::Jsonc => {
                return Err(query_failure("query-json-call-kind"));
            }
            GrammarFamily::Ron => return Err(query_failure("query-ron-data-call-unavailable")),
            GrammarFamily::Gyp => return Err(query_failure("query-gyp-data-call-unavailable")),
            GrammarFamily::Abap => return Err(query_failure("query-abap-unmodeled-call")),
            GrammarFamily::VbNet => return Err(query_failure("query-vbnet-unmodeled-call")),
            GrammarFamily::ActionScript => {
                return Err(query_failure("query-actionscript-unmodeled-call"));
            }
            GrammarFamily::Hack => {
                return Err(query_failure("query-hack-unmodeled-call"));
            }
            GrammarFamily::Vento => {
                return Err(query_failure("query-vento-javascript-call-unavailable"));
            }
            GrammarFamily::Toml => return Err(query_failure("query-toml-call-kind")),
            GrammarFamily::Yaml => return Err(query_failure("query-yaml-call-kind")),
            GrammarFamily::Html => return Err(query_failure("query-html-call-kind")),
            GrammarFamily::Sql => return Err(query_failure("query-sql-call-kind")),
            GrammarFamily::Markdown => return Err(query_failure("query-markdown-call-kind")),
            GrammarFamily::Astro => return Err(query_failure("query-astro-call-kind")),
            GrammarFamily::Svelte => return Err(query_failure("query-svelte-call-kind")),
            GrammarFamily::Slang => return Err(query_failure("query-slang-call-unavailable")),
            GrammarFamily::ObjectiveC => "objective_c.call",
            GrammarFamily::Nix => "nix.call",
            GrammarFamily::Matlab => return Err(query_failure("query-matlab-ambiguous-call")),
            GrammarFamily::Perl => return Err(query_failure("query-perl-unresolved-call")),
            GrammarFamily::Groovy => "groovy.call",
            GrammarFamily::Haskell => "haskell.application",
            GrammarFamily::FSharp | GrammarFamily::FSharpSignature => {
                return Err(query_failure("query-fsharp-unproven-call"));
            }
            GrammarFamily::CobolFixed | GrammarFamily::CobolFree => {
                return Err(query_failure("query-cobol-unproven-call"));
            }
            GrammarFamily::Vba | GrammarFamily::VisualBasicClassic => {
                return Err(query_failure("query-vba-ambiguous-call"));
            }
        },
        _ => canonical_syntax(family, capture.node.kind())
            .ok_or_else(|| query_failure("query-node-kind"))?,
    };
    let mut start = capture.node.start_byte();
    let mut end = capture.node.end_byte();
    if matches!(
        family,
        GrammarFamily::FSharp | GrammarFamily::FSharpSignature
    ) {
        let range =
            fsharp::capture_range(capture.node, role, source, cancellation, fsharp_captures)?
                .ok_or_else(|| query_failure("query-fsharp-range"))?;
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::Haskell {
        let range = haskell::capture_range(capture.node, role, cancellation)?
            .ok_or_else(|| query_failure("query-haskell-range"))?;
        start = range.start;
        end = range.end;
    }
    if matches!(family, GrammarFamily::CobolFixed | GrammarFamily::CobolFree) {
        let range = cobol::capture_range(capture.node, role, source, cancellation)?
            .ok_or_else(|| query_failure("query-cobol-range"))?;
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::Matlab && end == source.len().saturating_add(1) {
        // MATLAB's parser-only EOF delimiter cannot become source evidence.
        end = source.len();
    }
    if family.is_classic_basic()
        && matches!(role, StructuralRole::Signature | StructuralRole::Expression)
    {
        end = vba::header_end(capture.node, cancellation)?;
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Perl && role == StructuralRole::Signature {
        end = perl::header_end(capture.node);
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Matlab && role == StructuralRole::Definition {
        start = matlab::definition_start(capture.node);
    }
    if family == GrammarFamily::Matlab && role == StructuralRole::Signature {
        end = matlab::header_end(capture.node);
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Nix && role == StructuralRole::Signature {
        let range = nix::signature_range(capture.node)
            .ok_or_else(|| query_failure("query-nix-signature"))?;
        start = range.start;
        end = range.end;
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::ObjectiveC {
        let range = objective_c::capture_range(capture.node, role)
            .ok_or_else(|| query_failure("query-objective-c-range"))?;
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::Dart && role == StructuralRole::Definition {
        let range = dart::definition_range(capture.node);
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::PowerShell && role == StructuralRole::Signature {
        end = powershell::header_end(capture.node);
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Dart && role == StructuralRole::Signature {
        end = dart::header_end(capture.node);
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::R && role == StructuralRole::Signature {
        let range = r::signature_range(capture.node, source)
            .ok_or_else(|| query_failure("query-r-signature-header"))?;
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::Rust
        && role == StructuralRole::Signature
        && let Some(function) = capture.node.parent()
        && function.kind() == "function_item"
    {
        // Return types and where clauses belong to the signature; braces in
        // const expressions or comments are not the native function body.
        start = function.start_byte();
        end = function
            .child_by_field_name("body")
            .ok_or_else(|| query_failure("query-rust-signature-body"))?
            .start_byte();
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Sql
        && role == StructuralRole::Signature
        && matches!(capture.node.kind(), "create_function" | "tsql_procedure")
    {
        let range = sql::header_signature_range(capture.node, source, cancellation)?
            .ok_or_else(|| query_failure("query-sql-signature-header"))?;
        start = range.start;
        end = range.end;
    }
    if family == GrammarFamily::Sql
        && role == StructuralRole::Declaration
        && let Some(header_end) = sql::recovered_header_end(capture.node, cancellation)?
    {
        // A recovered native body proves no complete callable extent.
        end = header_end;
    }
    if family == GrammarFamily::Css && role == StructuralRole::ScopeType {
        // Keep raw header bytes: whitespace may terminate a CSS escape, and
        // braces inside strings must not be mistaken for the parser's body.
        let mut cursor = capture.node.walk();
        end = capture
            .node
            .named_children(&mut cursor)
            .find(|child| child.kind() == "block")
            .ok_or_else(|| query_failure("query-css-context-body"))?
            .start_byte();
    }
    if family == GrammarFamily::Groovy
        && role == StructuralRole::Signature
        && matches!(capture.node.kind(), "closure" | "gstring_closure")
    {
        end = groovy::closure_header_end(capture.node, cancellation)?;
    }
    if matches!(
        family,
        GrammarFamily::Swift
            | GrammarFamily::Bash
            | GrammarFamily::Solidity
            | GrammarFamily::Scala
            | GrammarFamily::Groovy
    ) && matches!(role, StructuralRole::Signature | StructuralRole::ScopeType)
    {
        if let Some(body) = capture.node.child_by_field_name("body") {
            end = body.start_byte();
        }
        // Bodies never participate in signatures or extension scope identity.
        while end > start && source.get(end - 1).is_some_and(u8::is_ascii_whitespace) {
            end -= 1;
        }
    }
    if family == GrammarFamily::Ruby && role == StructuralRole::Signature {
        let header_field = match capture.node.kind() {
            "class" => "superclass",
            "method" | "singleton_method" => "parameters",
            _ => return Err(query_failure("query-ruby-signature-kind")),
        };
        // Ruby permits parameterless methods without parentheses. Capture their
        // real headers, excluding bodies from compact signatures and identity.
        end = capture
            .node
            .child_by_field_name(header_field)
            .or_else(|| capture.node.child_by_field_name("name"))
            .ok_or_else(|| query_failure("query-ruby-signature-header"))?
            .end_byte();
    }
    if family == GrammarFamily::Ruby
        && role == StructuralRole::Definition
        && let Some(parent) = capture.node.parent()
        && parent.kind() == "singleton_method"
        && let Some(receiver) = parent.child_by_field_name("object")
    {
        // Singleton and instance methods with the same name are distinct bindings.
        // Keep the receiver in source-backed identity; dynamic receivers fail the
        // shared static-name boundary rather than aliasing an instance method.
        start = receiver.start_byte();
    }
    let mut capture_depth = if matches!(
        family,
        GrammarFamily::Perl
            | GrammarFamily::Groovy
            | GrammarFamily::Haskell
            | GrammarFamily::FSharp
            | GrammarFamily::FSharpSignature
            | GrammarFamily::CobolFixed
            | GrammarFamily::CobolFree
            | GrammarFamily::Ruby
    ) || (family == GrammarFamily::Markdown
        && matches!(role, StructuralRole::Module | StructuralRole::Signature)
        && capture.node.kind() == "fenced_code_block")
    {
        // Ruby LF terminators can leave a sole method and its body scope with
        // equal extents; their native nesting must still establish the parent.
        // A sole fence can share the file's extent. Its actual native nesting
        // keeps the file outside the example instead of winning a lexical tie.
        native_depth(capture.node, cancellation)?
    } else {
        0
    };
    if matches!(family, GrammarFamily::CobolFixed | GrammarFamily::CobolFree)
        && role == StructuralRole::Scope
        && capture.node.kind() == "program_definition"
    {
        // A program's environment belongs beneath its same-node declaration.
        capture_depth = capture_depth
            .checked_add(1)
            .ok_or_else(|| query_failure("query-native-depth"))?;
    }
    if family == GrammarFamily::Haskell
        && role == StructuralRole::Scope
        && matches!(
            capture.node.kind(),
            "function"
                | "bind"
                | "data_type"
                | "newtype"
                | "type_synomym"
                | "class"
                | "data_constructor"
                | "newtype_constructor"
                | "gadt_constructor"
        )
        && haskell::retain_capture(capture.node, StructuralRole::Declaration, cancellation)?
    {
        // One native node owns both its binding and its lexical environment.
        // The environment must be inside that binding so repeated equations
        // share a callable identity without merging their formal parameters.
        capture_depth = capture_depth
            .checked_add(1)
            .ok_or_else(|| query_failure("query-native-depth"))?;
    }
    if matches!(
        family,
        GrammarFamily::FSharp | GrammarFamily::FSharpSignature
    ) && role == StructuralRole::Scope
        && fsharp::scope_below_declaration(capture.node)
    {
        // Same-span lexical environments belong below their named declaration.
        capture_depth = capture_depth
            .checked_add(1)
            .ok_or_else(|| query_failure("query-native-depth"))?;
    }
    Ok(QueryCandidate {
        start,
        end,
        role,
        syntax,
        required: matches!(syntax, "python.plain_class" | "python.class_base"),
        native_depth: capture_depth,
    })
}

fn python_class_base_argument(node: tree_sitter::Node<'_>) -> bool {
    node.parent().is_some_and(|arguments| {
        arguments.parent().is_some_and(|class| {
            class.kind() == "class_definition"
                && class.child_by_field_name("superclasses") == Some(arguments)
        })
    })
}

pub(crate) fn typescript_computed_named_owner<'tree>(
    body: tree_sitter::Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<tree_sitter::Node<'tree>>, AdapterError> {
    ecmascript::type_shapes::computed_named_owner(body, source, cancellation)
}

fn native_depth(
    mut node: tree_sitter::Node<'_>,
    cancellation: &Cancellation,
) -> Result<usize, AdapterError> {
    let mut depth = 0usize;
    while let Some(parent) = node.parent() {
        cancellation.check()?;
        depth = depth
            .checked_add(1)
            .ok_or_else(|| query_failure("query-native-depth"))?;
        node = parent;
    }
    Ok(depth)
}

pub(crate) fn python_call_expression<'tree>(
    mut node: tree_sitter::Node<'tree>,
    cancellation: &Cancellation,
) -> Result<tree_sitter::Node<'tree>, AdapterError> {
    while node.kind() == "parenthesized_expression" && !node.has_error() {
        let mut cursor = node.walk();
        let mut expression = None;
        for child in node.named_children(&mut cursor) {
            cancellation.check()?;
            if child.kind() == "comment" {
                continue;
            }
            if expression.replace(child).is_some() {
                return Ok(node);
            }
        }
        let Some(inner) = expression else {
            break;
        };
        node = inner;
    }
    Ok(node)
}

fn python_import_binder(imported: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    match imported.kind() {
        "aliased_import" => imported.child_by_field_name("alias"),
        "dotted_name" => imported.named_child(0),
        _ => None,
    }
}

fn python_import_binding(node: tree_sitter::Node<'_>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let Some(imported) = node.parent() else {
        return false;
    };
    if python_import_binder(imported) != Some(node) {
        return false;
    }
    let Some(statement) = imported.parent() else {
        return false;
    };
    match statement.kind() {
        "import_statement" | "future_import_statement" => true,
        "import_from_statement" => statement
            .child_by_field_name("module_name")
            .is_some_and(|module| module != imported),
        _ => false,
    }
}

fn is_c_function_prototype(node: tree_sitter::Node<'_>) -> bool {
    if node.kind() != "declaration" {
        return false;
    }
    let mut declarator = node.child_by_field_name("declarator");
    while let Some(node) = declarator {
        match node.kind() {
            "pointer_declarator" => declarator = node.child_by_field_name("declarator"),
            // Outer pointers change the return type. Require a direct function
            // name so a parenthesized function-pointer variable is not promoted.
            "function_declarator" => {
                return node
                    .child_by_field_name("declarator")
                    .is_some_and(|name| name.kind() == "identifier");
            }
            _ => return false,
        }
    }
    false
}

fn is_cpp_function_prototype(
    node: tree_sitter::Node<'_>,
    maximum_nodes: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if node.kind() != "declaration"
        || node.is_missing()
        || node.has_error()
        || node.child_by_field_name("type").is_none()
        || node.child_by_field_name("value").is_some()
        || node.child_by_field_name("default_value").is_some()
    {
        return Ok(false);
    }
    let maximum = maximum_nodes.min(HARD_MAX_QUERY_FACTS);
    let mut visited = 0_usize;
    let mut step = || -> Result<(), AdapterError> {
        cancellation.check()?;
        if visited >= maximum {
            return Err(AdapterError::Sink(SinkError::StreamLimit {
                resource: ResourceKind::SyntaxNodes,
                observed: visited.saturating_add(1),
                limit: maximum,
            }));
        }
        visited += 1;
        Ok(())
    };

    // A declaration can own several declarators; selecting its first field alone
    // would misclassify mixed variable/function declarations as one function.
    let mut declarator = None;
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            step()?;
            if cursor.field_name() == Some("declarator") {
                if declarator.is_some() {
                    return Ok(false);
                }
                declarator = Some(cursor.node());
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    let Some(mut declarator) = declarator else {
        return Ok(false);
    };

    // Only written namespace headers and the translation unit establish the
    // free-function owner here. Recovery in a later sibling is independent.
    let mut current = node;
    loop {
        step()?;
        let Some(parent) = current.parent() else {
            return Ok(false);
        };
        if !matches!(parent.kind(), "translation_unit" | "declaration_list") {
            return Ok(false);
        }
        // Earlier recovery can hide an enclosing owner. Later recovery cannot
        // change this already written declaration's owner boundary.
        if parent.has_error() {
            let mut earlier = parent.walk();
            if !earlier.goto_first_child() {
                return Ok(false);
            }
            loop {
                step()?;
                let sibling = earlier.node();
                if sibling == current {
                    break;
                }
                if sibling.is_missing() || sibling.has_error() {
                    return Ok(false);
                }
                if !earlier.goto_next_sibling() {
                    return Ok(false);
                }
            }
        }
        if parent.kind() == "translation_unit" {
            if parent.parent().is_some() {
                return Ok(false);
            }
            break;
        }
        if parent.kind() != "declaration_list" || parent.is_missing() || parent.is_error() {
            return Ok(false);
        }
        let Some(namespace) = parent
            .parent()
            .filter(|owner| owner.kind() == "namespace_definition")
        else {
            return Ok(false);
        };
        let Some(name) = namespace.child_by_field_name("name") else {
            return Ok(false);
        };
        if namespace.is_missing()
            || namespace.is_error()
            || name.is_missing()
            || name.has_error()
            || namespace.child_by_field_name("body") != Some(parent)
            || !parent
                .child(0)
                .is_some_and(|opening| opening.kind() == "{" && !opening.is_missing())
        {
            return Ok(false);
        }
        let mut header = namespace.walk();
        if !header.goto_first_child() {
            return Ok(false);
        }
        loop {
            step()?;
            let child = header.node();
            if child == parent {
                break;
            }
            if child.is_missing() || child.has_error() || !header.goto_next_sibling() {
                return Ok(false);
            }
        }
        current = namespace;
    }

    loop {
        step()?;
        declarator = match declarator.kind() {
            "pointer_declarator" => {
                let Some(inner) = declarator.child_by_field_name("declarator") else {
                    return Ok(false);
                };
                inner
            }
            "reference_declarator" if declarator.named_child_count() == 1 => {
                let Some(inner) = declarator.named_child(0) else {
                    return Ok(false);
                };
                inner
            }
            // Parentheses under the function declarator denote a pointer or
            // reference variable; an explicitly qualified owner is unproved.
            "function_declarator" => {
                return Ok(declarator
                    .child_by_field_name("declarator")
                    .is_some_and(|name| {
                        name.kind() == "identifier"
                            && !name.is_missing()
                            && !name.byte_range().is_empty()
                    }));
            }
            _ => return Ok(false),
        };
    }
}

fn is_php_named_class_constructor(method: tree_sitter::Node<'_>, source: &[u8]) -> bool {
    let Some(name) = method.child_by_field_name("name") else {
        return false;
    };
    if !source
        .get(name.byte_range())
        .is_some_and(|name| name.eq_ignore_ascii_case(b"__construct"))
    {
        return false;
    }
    let Some(body) = method
        .parent()
        .filter(|parent| parent.kind() == "declaration_list")
    else {
        return false;
    };
    // Anonymous owners have no retained named identity here; promoting their
    // methods would misattribute a Constructor to an outer named owner.
    body.parent().is_some_and(|owner| {
        owner.kind() == "class_declaration"
            && owner.child_by_field_name("name").is_some()
            && owner.child_by_field_name("body") == Some(body)
    })
}

fn lua_declaration_syntax(node: tree_sitter::Node<'_>, source: &[u8]) -> Option<&'static str> {
    Some(match node.kind() {
        "function_declaration" => {
            if node.child(0).is_some_and(|child| child.kind() == "local") {
                "lua.local_function"
            } else if node
                .child_by_field_name("name")
                .is_some_and(|name| name.kind() == "method_index_expression")
            {
                "lua.method"
            } else {
                "lua.function"
            }
        }
        "assignment_statement" => "lua.function",
        "field" => "lua.field_function",
        "identifier"
            if node
                .parent()
                .is_some_and(|parent| parent.kind() == "parameters") =>
        {
            "lua.parameter"
        }
        "identifier" => lua_binding_syntax(node, source),
        "variable_declaration" => {
            let binding = node
                .named_child(0)
                .and_then(|child| {
                    if child.kind() == "assignment_statement" {
                        child.named_child(0)
                    } else {
                        Some(child)
                    }
                })
                .and_then(|list| list.child_by_field_name("name"));
            binding.map_or("lua.variable", |binding| {
                lua_binding_syntax(binding, source)
            })
        }
        _ => return None,
    })
}

fn lua_nonlexical_identifier(node: tree_sitter::Node<'_>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    node.parent().is_some_and(|parent| match parent.kind() {
        "attribute" | "label_statement" | "goto_statement" => true,
        "dot_index_expression" => parent.child_by_field_name("field") == Some(node),
        "method_index_expression" => parent.child_by_field_name("method") == Some(node),
        "field" => {
            parent.child_by_field_name("name") == Some(node)
                && parent.child(0).is_some_and(|child| child.kind() != "[")
        }
        _ => false,
    })
}

fn lua_binding_syntax(binding: tree_sitter::Node<'_>, source: &[u8]) -> &'static str {
    let constant = binding
        .next_named_sibling()
        .filter(|node| node.kind() == "attribute")
        .and_then(|attribute| attribute.named_child(0))
        .and_then(|name| source.get(name.byte_range()))
        .is_some_and(|name| name == b"const");
    if constant {
        "lua.constant"
    } else {
        "lua.variable"
    }
}

const fn supports_terminal_call_name(family: GrammarFamily) -> bool {
    matches!(
        family,
        GrammarFamily::Apex
            | GrammarFamily::C
            | GrammarFamily::Cpp
            | GrammarFamily::Cuda
            | GrammarFamily::CSharp
            | GrammarFamily::Go
            | GrammarFamily::Java
            | GrammarFamily::Php
            | GrammarFamily::Lua
            | GrammarFamily::Ruby
            | GrammarFamily::Bash
            | GrammarFamily::R
            | GrammarFamily::Solidity
            | GrammarFamily::Scala
            | GrammarFamily::Dart
            | GrammarFamily::PowerShell
            | GrammarFamily::Nix
            | GrammarFamily::Groovy
            | GrammarFamily::Haskell
            | GrammarFamily::Fortran
    )
}

const fn supports_test_attribute(family: GrammarFamily) -> bool {
    matches!(
        family,
        GrammarFamily::Cpp | GrammarFamily::Cuda | GrammarFamily::Java
    )
}

fn canonical_syntax(family: GrammarFamily, native: &str) -> Option<&'static str> {
    match (family, native) {
        (GrammarFamily::Sparql, "unit") => Some("sparql.file"),
        (GrammarFamily::N3, "n3_doc") => Some("n3.file"),
        (GrammarFamily::Dql, "document") => Some("dql.file"),
        (GrammarFamily::NTriples, "document") => Some("ntriples.file"),
        (GrammarFamily::NQuads, "document") => Some("nquads.file"),
        (GrammarFamily::NQuadsDgraph, "document") => Some("nquads-dgraph.file"),
        (GrammarFamily::Trig, "document") => Some("trig.file"),
        (GrammarFamily::Turtle, "document") => Some("turtle.file"),
        (GrammarFamily::Idris, "idris") => Some("idris.file"),
        (GrammarFamily::Idris, "comment") => Some("idris.comment"),
        (GrammarFamily::Idris, "string" | "raw_string" | "triple_quote_string") => {
            Some("idris.string")
        }
        (GrammarFamily::Sed, "script") => Some("sed.file"),
        (GrammarFamily::Sed, "comment") => Some("sed.comment"),
        (GrammarFamily::Sed, "translation_string") => Some("sed.string"),
        (GrammarFamily::Markdown, "document") => Some("markdown.file"),
        (GrammarFamily::Markdown, "section") => Some("markdown.section"),
        (GrammarFamily::Markdown, "link_reference_definition") => Some("markdown.link_definition"),
        (GrammarFamily::Markdown, "inline" | "pipe_table_cell") => Some("markdown.inline"),
        (GrammarFamily::Markdown, "link_label") => Some("markdown.link_label"),
        (GrammarFamily::Markdown, "block_continuation") => Some("markdown.continuation"),
        (GrammarFamily::Markdown, "fenced_code_block") => Some("markdown.code_block"),
        (GrammarFamily::Markdown, "paragraph") => Some("markdown.paragraph"),
        (GrammarFamily::Markdown, "atx_heading" | "setext_heading") => Some("markdown.heading"),
        (
            GrammarFamily::Markdown,
            "indented_code_block" | "html_block" | "minus_metadata" | "plus_metadata",
        ) => Some("markdown.embedded_text"),
        (GrammarFamily::Dart, native) => dart::canonical_syntax(native),
        (GrammarFamily::PowerShell, native) => powershell::canonical_syntax(native),
        (GrammarFamily::Scala, native) => scala::canonical_syntax(native),
        (GrammarFamily::Solidity, "source_file") => Some("solidity.file"),
        (GrammarFamily::Solidity, "contract_declaration" | "library_declaration") => {
            Some("solidity.class")
        }
        (GrammarFamily::Solidity, "interface_declaration") => Some("solidity.interface"),
        (GrammarFamily::Solidity, "struct_declaration") => Some("solidity.struct"),
        (GrammarFamily::Solidity, "enum_declaration") => Some("solidity.enum"),
        (GrammarFamily::Solidity, "enum_value") => Some("solidity.enum_value"),
        (GrammarFamily::Solidity, "user_defined_type_definition") => Some("solidity.type"),
        (GrammarFamily::Solidity, "function_definition" | "fallback_receive_definition") => {
            Some("solidity.function")
        }
        (GrammarFamily::Solidity, "constructor_definition") => Some("solidity.constructor"),
        (GrammarFamily::Solidity, "modifier_definition") => Some("solidity.modifier"),
        (GrammarFamily::Solidity, "event_definition") => Some("solidity.event"),
        (GrammarFamily::Solidity, "error_declaration") => Some("solidity.error"),
        (GrammarFamily::Solidity, "state_variable_declaration" | "struct_member") => {
            Some("solidity.field")
        }
        (GrammarFamily::Solidity, "constant_variable_declaration") => Some("solidity.constant"),
        (GrammarFamily::Solidity, "variable_declaration") => Some("solidity.variable"),
        (GrammarFamily::Solidity, "parameter" | "event_parameter" | "error_parameter") => {
            Some("solidity.parameter")
        }
        (GrammarFamily::Solidity, "identifier" | "constructor" | "fallback" | "receive") => {
            Some("solidity.identifier")
        }
        (GrammarFamily::Solidity, "user_defined_type") => Some("solidity.type_name"),
        (GrammarFamily::Solidity, "import_directive") => Some("solidity.import"),
        (GrammarFamily::Solidity, "function_body" | "block_statement") => Some("solidity.block"),
        (GrammarFamily::Solidity, "assembly_statement") => Some("solidity.assembly"),
        (GrammarFamily::Solidity, "for_statement") => Some("solidity.for"),
        (GrammarFamily::Solidity, "comment") => Some("solidity.comment"),
        (GrammarFamily::Solidity, "string") => Some("solidity.string"),
        (GrammarFamily::Sql, "program") => Some("sql.file"),
        (GrammarFamily::R, "program") => Some("r.file"),
        (GrammarFamily::R, "function_definition") => Some("r.function"),
        (GrammarFamily::R, "parameter") => Some("r.parameter"),
        (GrammarFamily::R, "identifier" | "dots" | "dot_dot_i") => Some("r.identifier"),
        (GrammarFamily::R, "namespace_operator") => Some("r.namespace_name"),
        (GrammarFamily::R, "extract_operator") => Some("r.member_name"),
        (GrammarFamily::R, "string") => Some("r.string"),
        (GrammarFamily::R, "comment") => Some("r.comment"),
        (GrammarFamily::Sql, "create_table") => Some("sql.table"),
        (GrammarFamily::Sql, "create_view") => Some("sql.view"),
        (GrammarFamily::Sql, "create_materialized_view") => Some("sql.materialized_view"),
        (GrammarFamily::Sql, "create_index") => Some("sql.index"),
        (GrammarFamily::Sql, "create_schema") => Some("sql.schema"),
        (GrammarFamily::Sql, "create_database") => Some("sql.database"),
        (GrammarFamily::Sql, "create_role") => Some("sql.role"),
        (GrammarFamily::Sql, "create_sequence") => Some("sql.sequence"),
        (GrammarFamily::Sql, "create_extension") => Some("sql.extension"),
        (GrammarFamily::Sql, "create_trigger") => Some("sql.trigger"),
        (GrammarFamily::Sql, "create_type") => Some("sql.type"),
        (GrammarFamily::Sql, "create_function") => Some("sql.function"),
        (GrammarFamily::Sql, "tsql_procedure" | "tsql_procedure_header") => Some("sql.function"),
        (GrammarFamily::Sql, "tsql_parameter") => Some("sql.parameter"),
        (GrammarFamily::Sql, "tsql_variable" | "tsql_table_variable") => Some("sql.variable"),
        (GrammarFamily::Sql, "tsql_body") => Some("sql.body"),
        (GrammarFamily::Sql, "tsql_rejected_body") => Some("sql.unsupported_body"),
        (GrammarFamily::Sql, "function_arguments") => Some("sql.arguments"),
        (GrammarFamily::Sql, "function_body") => Some("sql.body"),
        (GrammarFamily::Sql, "function_argument") => Some("sql.parameter"),
        (GrammarFamily::Sql, "column_definition") => Some("sql.column"),
        (GrammarFamily::Sql, "object_reference" | "identifier") => Some("sql.identifier"),
        (GrammarFamily::Sql, "literal") => Some("sql.literal"),
        (GrammarFamily::Sql, "comment" | "marginalia") => Some("sql.comment"),
        (GrammarFamily::Html, "document") => Some("html.file"),
        (GrammarFamily::Astro, "document") => Some("astro.file"),
        (GrammarFamily::Astro, "element" | "script_element" | "style_element") => {
            Some("astro.element")
        }
        (GrammarFamily::Astro, "tag_name") => Some("astro.tag_name"),
        (GrammarFamily::Astro, "attribute") => Some("astro.attribute"),
        (GrammarFamily::Astro, "attribute_name") => Some("astro.attribute_name"),
        (GrammarFamily::Astro, "frontmatter_js_block") => Some("astro.frontmatter"),
        (GrammarFamily::Astro, "raw_text") => Some("astro.embedded_text"),
        (
            GrammarFamily::Astro,
            "html_interpolation" | "attribute_interpolation" | "attribute_backtick_string",
        ) => Some("astro.expression"),
        (GrammarFamily::Astro, "erroneous_end_tag") => Some("astro.unmatched_end_tag"),
        (GrammarFamily::Astro, "attribute_value" | "text") => Some("astro.text"),
        (GrammarFamily::Astro, "comment") => Some("astro.comment"),
        (GrammarFamily::Html, "element" | "script_element" | "style_element") => {
            Some("html.element")
        }
        (GrammarFamily::Html, "tag_name") => Some("html.tag_name"),
        (GrammarFamily::Html, "attribute") => Some("html.attribute"),
        (GrammarFamily::Html, "attribute_name") => Some("html.attribute_name"),
        (GrammarFamily::Html, "raw_text") => Some("html.embedded_text"),
        (GrammarFamily::Html, "erroneous_end_tag") => Some("html.unmatched_end_tag"),
        (GrammarFamily::Html, "attribute_value" | "text" | "entity") => Some("html.text"),
        (GrammarFamily::Html, "comment") => Some("html.comment"),
        (GrammarFamily::Ron, "source_file") => Some("ron.file"),
        (GrammarFamily::Ron, "struct_entry" | "map_entry") => Some("ron.property"),
        (GrammarFamily::Ron, "map") => Some("ron.map"),
        (GrammarFamily::Ron, "struct") => Some("ron.struct"),
        (GrammarFamily::Ron, "tuple") => Some("ron.tuple"),
        (GrammarFamily::Ron, "array") => Some("ron.array"),
        (GrammarFamily::Ron, "string") => Some("ron.string"),
        (GrammarFamily::Ron, "line_comment" | "block_comment") => Some("ron.comment"),
        (GrammarFamily::Toml, "document") => Some("toml.file"),
        (GrammarFamily::Toml, "table") => Some("toml.table"),
        (GrammarFamily::Toml, "table_array_element") => Some("toml.table_array_element"),
        (GrammarFamily::Toml, "pair") => Some("toml.property"),
        (GrammarFamily::Toml, "array") => Some("toml.array"),
        (GrammarFamily::Toml, "inline_table") => Some("toml.inline_table"),
        (GrammarFamily::Toml, "bare_key" | "quoted_key" | "dotted_key") => Some("toml.key"),
        (GrammarFamily::Toml, "string") => Some("toml.string"),
        (GrammarFamily::Toml, "comment") => Some("toml.comment"),
        (GrammarFamily::Json, "document") => Some("json.file"),
        (GrammarFamily::Json, "pair") => Some("json.property"),
        (GrammarFamily::Json, "object") => Some("json.object"),
        (GrammarFamily::Json, "array") => Some("json.array"),
        (GrammarFamily::Json, "string") => Some("json.string"),
        (GrammarFamily::Json, "comment") => Some("json.comment"),
        (GrammarFamily::Jsonc, "document") => Some("jsonc.file"),
        (GrammarFamily::Jsonc, "pair") => Some("jsonc.property"),
        (GrammarFamily::Jsonc, "object") => Some("jsonc.object"),
        (GrammarFamily::Jsonc, "array") => Some("jsonc.array"),
        (GrammarFamily::Jsonc, "string") => Some("jsonc.string"),
        (GrammarFamily::Jsonc, "comment") => Some("jsonc.comment"),
        (GrammarFamily::Bash, "program") => Some("bash.file"),
        (GrammarFamily::Bash, "function_definition") => Some("bash.function"),
        (GrammarFamily::Bash, "variable_assignment") => Some("bash.variable"),
        (GrammarFamily::Bash, "variable_name") => Some("bash.variable"),
        (GrammarFamily::Bash, "special_variable_name" | "word") => Some("bash.identifier"),
        (GrammarFamily::Bash, "compound_statement" | "do_group") => Some("bash.block"),
        (GrammarFamily::Bash, "subshell") => Some("bash.subshell"),
        (GrammarFamily::Bash, "while_statement") => Some("bash.pipeline_loop"),
        (GrammarFamily::Bash, "comment") => Some("bash.comment"),
        (GrammarFamily::Bash, "string" | "raw_string" | "heredoc_body") => Some("bash.string"),
        (GrammarFamily::Css, "stylesheet") => Some("css.file"),
        (GrammarFamily::Css, "rule_set") => Some("css.style_rule"),
        (GrammarFamily::Css, "selectors") => Some("css.selectors"),
        (GrammarFamily::Css, "keyframes_statement") => Some("css.keyframes"),
        (GrammarFamily::Css, "keyframes_name" | "property_name") => Some("css.identifier"),
        (GrammarFamily::Css, "declaration") => Some("css.property"),
        (GrammarFamily::Css, "import_statement") => Some("css.import"),
        (GrammarFamily::Css, "media_statement") => Some("css.media"),
        (GrammarFamily::Css, "supports_statement") => Some("css.supports"),
        (GrammarFamily::Css, "scope_statement") => Some("css.scope"),
        (GrammarFamily::Css, "at_rule") => Some("css.at_rule"),
        (GrammarFamily::Css, "at_keyword") => Some("css.at_keyword"),
        (GrammarFamily::Css, "keyframe_block") => Some("css.keyframe_step"),
        (GrammarFamily::Css, "block" | "keyframe_block_list") => Some("css.block"),
        (GrammarFamily::Css, "comment" | "js_comment") => Some("css.comment"),
        (GrammarFamily::Css, "string_value") => Some("css.string"),
        (GrammarFamily::Swift, "source_file") => Some("swift.file"),
        (GrammarFamily::Swift, "class_declaration") => Some("swift.type_scope"),
        (GrammarFamily::Swift, "protocol_declaration") => Some("swift.protocol"),
        (GrammarFamily::Swift, "function_declaration" | "protocol_function_declaration") => {
            Some("swift.function")
        }
        (GrammarFamily::Swift, "init_declaration") => Some("swift.constructor"),
        (GrammarFamily::Swift, "deinit_declaration") => Some("swift.method"),
        (GrammarFamily::Swift, "pattern") => Some("swift.binding"),
        (GrammarFamily::Swift, "parameter") => Some("swift.parameter"),
        (GrammarFamily::Swift, "typealias_declaration") => Some("swift.type_alias"),
        (GrammarFamily::Swift, "simple_identifier" | "type_identifier" | "init" | "deinit") => {
            Some("swift.identifier")
        }
        (GrammarFamily::Swift, "import_declaration") => Some("swift.import"),
        (
            GrammarFamily::Swift,
            "class_body" | "enum_class_body" | "protocol_body" | "function_body" | "statements"
            | "lambda_literal",
        ) => Some("swift.block"),
        (GrammarFamily::Swift, "comment" | "multiline_comment") => Some("swift.comment"),
        (
            GrammarFamily::Swift,
            "line_string_literal" | "multi_line_string_literal" | "raw_string_literal",
        ) => Some("swift.string"),
        (GrammarFamily::Ruby, "program") => Some("ruby.file"),
        (GrammarFamily::Ruby, "class") => Some("ruby.class"),
        (GrammarFamily::Ruby, "module") => Some("ruby.namespace"),
        (GrammarFamily::Ruby, "method" | "singleton_method") => Some("ruby.method"),
        (GrammarFamily::Ruby, "singleton_class") => Some("ruby.singleton_class"),
        (GrammarFamily::Ruby, "body_statement" | "block" | "do_block") => Some("ruby.block"),
        (GrammarFamily::Ruby, "method_parameters" | "block_parameters") => Some("ruby.parameters"),
        (
            GrammarFamily::Ruby,
            "identifier" | "constant" | "instance_variable" | "class_variable" | "global_variable"
            | "operator" | "setter",
        ) => Some("ruby.identifier"),
        (GrammarFamily::Ruby, "scope_resolution") => Some("ruby.qualified_identifier"),
        (GrammarFamily::Ruby, "assignment") => Some("ruby.variable"),
        (GrammarFamily::Ruby, "comment") => Some("ruby.comment"),
        (GrammarFamily::Ruby, "string" | "heredoc_body" | "simple_symbol" | "delimited_symbol") => {
            Some("ruby.string")
        }
        (GrammarFamily::Lua, "chunk") => Some("lua.file"),
        (GrammarFamily::Lua, "block") => Some("lua.block"),
        (GrammarFamily::Lua, "for_statement") => Some("lua.for"),
        (GrammarFamily::Lua, "repeat_statement") => Some("lua.repeat"),
        (GrammarFamily::Lua, "function_declaration" | "function_definition") => {
            Some("lua.function")
        }
        (GrammarFamily::Lua, "parameters") => Some("lua.parameters"),
        (GrammarFamily::Lua, "variable_declaration") => Some("lua.local_binding"),
        (GrammarFamily::Lua, "assignment_statement") => Some("lua.variable"),
        (GrammarFamily::Lua, "field") => Some("lua.field"),
        (GrammarFamily::Lua, "identifier") => Some("lua.identifier"),
        (GrammarFamily::Lua, "dot_index_expression" | "method_index_expression") => {
            Some("lua.qualified_name")
        }
        (GrammarFamily::Lua, "comment") => Some("lua.comment"),
        (GrammarFamily::Lua, "string") => Some("lua.string"),
        (GrammarFamily::Rust, "source_file") => Some("rust.file"),
        (GrammarFamily::Rust, "mod_item") => Some("rust.module"),
        (GrammarFamily::Rust, "function_item") => Some("rust.function"),
        (GrammarFamily::Rust, "struct_item") => Some("rust.struct"),
        (GrammarFamily::Rust, "field_declaration") => Some("rust.field"),
        (GrammarFamily::Rust, "field_identifier") => Some("rust.field_identifier"),
        (GrammarFamily::Rust, "enum_item") => Some("rust.enum"),
        (GrammarFamily::Rust, "trait_item") => Some("rust.trait"),
        (GrammarFamily::Rust, "type_item") => Some("rust.type"),
        (GrammarFamily::Rust, "const_item") => Some("rust.const"),
        (GrammarFamily::Rust, "static_item") => Some("rust.static"),
        (GrammarFamily::Rust, "use_declaration") => Some("rust.use"),
        (GrammarFamily::Rust, "parameters") => Some("rust.parameters"),
        (GrammarFamily::Rust, "impl_item") => Some("rust.impl"),
        (GrammarFamily::Rust, "block") => Some("rust.block"),
        (GrammarFamily::Rust, "identifier") => Some("rust.identifier"),
        (GrammarFamily::Rust, "type_identifier") => Some("rust.type_identifier"),
        (GrammarFamily::Rust, "line_comment") => Some("rust.line_comment"),
        (GrammarFamily::Rust, "block_comment") => Some("rust.block_comment"),
        (GrammarFamily::Rust, "string_literal") => Some("rust.string"),
        (GrammarFamily::Python, "module") => Some("python.module"),
        (GrammarFamily::Python, "assignment") => Some("python.module_variable"),
        (GrammarFamily::Python, "for_statement") => Some("python.for"),
        (GrammarFamily::Python, "augmented_assignment") => Some("python.augmented_assignment"),
        (GrammarFamily::Python, "function_definition") => Some("python.function"),
        (GrammarFamily::Python, "lambda") => Some("python.lambda"),
        (GrammarFamily::Python, "list_comprehension") => Some("python.list_comprehension"),
        (GrammarFamily::Python, "set_comprehension") => Some("python.set_comprehension"),
        (GrammarFamily::Python, "dictionary_comprehension") => {
            Some("python.dictionary_comprehension")
        }
        (GrammarFamily::Python, "generator_expression") => Some("python.generator_expression"),
        (GrammarFamily::Python, "class_definition") => Some("python.class"),
        (GrammarFamily::Python, "import_statement") => Some("python.import"),
        (GrammarFamily::Python, "import_from_statement") => Some("python.import_from"),
        (GrammarFamily::Python, "future_import_statement") => Some("python.future_import"),
        (GrammarFamily::Python, "parameters") => Some("python.parameters"),
        (
            GrammarFamily::Python,
            "typed_parameter"
            | "default_parameter"
            | "typed_default_parameter"
            | "list_splat_pattern"
            | "dictionary_splat_pattern",
        ) => Some("python.parameter"),
        (GrammarFamily::Python, "block") => Some("python.block"),
        (GrammarFamily::Python, "identifier") => Some("python.identifier"),
        (GrammarFamily::Python, "comment") => Some("python.comment"),
        (GrammarFamily::Python, "string") => Some("python.string"),
        (GrammarFamily::JavaScript, "program") => Some("javascript.program"),
        (GrammarFamily::JavaScript, "function_declaration") => Some("javascript.function"),
        (GrammarFamily::JavaScript, "class_declaration") => Some("javascript.class"),
        (GrammarFamily::JavaScript, "method_definition") => Some("javascript.method"),
        (GrammarFamily::JavaScript, "variable_declarator") => Some("javascript.variable"),
        (GrammarFamily::JavaScript, "import_statement") => Some("javascript.native_import"),
        (GrammarFamily::JavaScript, "formal_parameters") => Some("javascript.parameters"),
        (GrammarFamily::JavaScript, "statement_block") => Some("javascript.block"),
        (GrammarFamily::JavaScript, "for_statement" | "for_in_statement") => Some("javascript.for"),
        (GrammarFamily::JavaScript, "catch_clause") => Some("javascript.catch"),
        (GrammarFamily::JavaScript, "switch_body") => Some("javascript.switch"),
        (GrammarFamily::JavaScript, "class_static_block") => Some("javascript.static_block"),
        (
            GrammarFamily::JavaScript,
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern",
        ) => Some("javascript.identifier"),
        (
            GrammarFamily::JavaScript,
            "function_expression"
            | "generator_function"
            | "arrow_function"
            | "function_type"
            | "constructor_type"
            | "call_signature"
            | "construct_signature",
        ) => Some("javascript.lambda"),
        (GrammarFamily::JavaScript, "generator_function_declaration" | "function_signature") => {
            Some("javascript.function")
        }
        (GrammarFamily::JavaScript, "method_signature" | "abstract_method_signature") => {
            Some("javascript.method")
        }
        (GrammarFamily::JavaScript, "type_identifier") => Some("javascript.identifier"),
        (GrammarFamily::JavaScript, "property_identifier") => {
            Some("javascript.property_identifier")
        }
        (GrammarFamily::JavaScript, "comment") => Some("javascript.comment"),
        (GrammarFamily::JavaScript, "string") => Some("javascript.string"),
        (GrammarFamily::JavaScript, "template_string") => Some("javascript.template"),
        (GrammarFamily::Java, "program") => Some("java.program"),
        (GrammarFamily::Java, "package_declaration") => Some("java.package"),
        (GrammarFamily::Java, "module_declaration") => Some("java.module"),
        (GrammarFamily::Java, "class_declaration") => Some("java.class"),
        (GrammarFamily::Java, "interface_declaration") => Some("java.interface"),
        (GrammarFamily::Java, "annotation_type_declaration") => Some("java.annotation"),
        (GrammarFamily::Java, "annotation_type_element_declaration") => {
            Some("java.annotation_element")
        }
        (GrammarFamily::Java, "enum_declaration") => Some("java.enum"),
        (GrammarFamily::Java, "record_declaration") => Some("java.record"),
        (GrammarFamily::Java, "method_declaration") => Some("java.method"),
        (GrammarFamily::Java, "constructor_declaration") => Some("java.constructor"),
        (GrammarFamily::Java, "field_declaration") => Some("java.field"),
        (GrammarFamily::Java, "local_variable_declaration") => Some("java.local_variable"),
        (GrammarFamily::Java, "variable_declarator") => Some("java.variable"),
        (GrammarFamily::Java, "import_declaration") => Some("java.import"),
        (GrammarFamily::Java, "formal_parameters") => Some("java.parameters"),
        (GrammarFamily::Java, "formal_parameter") => Some("java.parameter"),
        (GrammarFamily::Java, "(") => Some("java.parameters"),
        (GrammarFamily::Java, "block") => Some("java.block"),
        (GrammarFamily::Java, "identifier") => Some("java.identifier"),
        (GrammarFamily::Java, "scoped_identifier") => Some("java.qualified_identifier"),
        (GrammarFamily::Java, "line_comment") => Some("java.line_comment"),
        (GrammarFamily::Java, "block_comment") => Some("java.block_comment"),
        (GrammarFamily::Java, "string_literal") => Some("java.string"),
        (GrammarFamily::Go, "source_file") => Some("go.file"),
        (GrammarFamily::Go, "package_clause") => Some("go.package"),
        (GrammarFamily::Go, "function_declaration") => Some("go.function"),
        (GrammarFamily::Go, "method_declaration") => Some("go.method"),
        (GrammarFamily::Go, "type_spec") => Some("go.type"),
        (GrammarFamily::Go, "var_spec") => Some("go.variable"),
        (GrammarFamily::Go, "const_spec") => Some("go.constant"),
        (GrammarFamily::Go, "import_declaration") => Some("go.import"),
        (GrammarFamily::Go, "parameter_list") => Some("go.parameters"),
        (GrammarFamily::Go, "block") => Some("go.block"),
        (GrammarFamily::Go, "identifier") => Some("go.identifier"),
        (GrammarFamily::Go, "field_identifier") => Some("go.field_identifier"),
        (GrammarFamily::Go, "type_identifier") => Some("go.type_identifier"),
        (GrammarFamily::Go, "package_identifier") => Some("go.package_identifier"),
        (GrammarFamily::Go, "comment") => Some("go.comment"),
        (GrammarFamily::Go, "interpreted_string_literal") => Some("go.string"),
        (GrammarFamily::Go, "raw_string_literal") => Some("go.raw_string"),
        (GrammarFamily::TypeScript, "program") => Some("typescript.program"),
        (GrammarFamily::TypeScript, "function_declaration") => Some("typescript.function"),
        (GrammarFamily::TypeScript, "function_signature") => Some("typescript.function_signature"),
        (GrammarFamily::TypeScript, "class_declaration") => Some("typescript.class"),
        (GrammarFamily::TypeScript, "abstract_class_declaration") => {
            Some("typescript.abstract_class")
        }
        (GrammarFamily::TypeScript, "interface_declaration") => Some("typescript.interface"),
        (GrammarFamily::TypeScript, "internal_module") => Some("typescript.namespace"),
        (GrammarFamily::TypeScript, "property_signature") => Some("typescript.field"),
        (GrammarFamily::TypeScript, "type_alias_declaration") => Some("typescript.type_alias"),
        (GrammarFamily::TypeScript, "type_parameter") => Some("typescript.type_parameter"),
        (GrammarFamily::TypeScript, "enum_declaration") => Some("typescript.enum"),
        (GrammarFamily::TypeScript, "method_definition") => Some("typescript.method"),
        (GrammarFamily::TypeScript, "method_signature") => Some("typescript.method_signature"),
        (GrammarFamily::TypeScript, "abstract_method_signature") => {
            Some("typescript.abstract_method")
        }
        (GrammarFamily::TypeScript, "variable_declarator") => Some("typescript.variable"),
        (GrammarFamily::TypeScript, "import_statement") => Some("typescript.native_import"),
        (GrammarFamily::TypeScript, "import_alias") => Some("typescript.import"),
        (GrammarFamily::TypeScript, "formal_parameters") => Some("typescript.parameters"),
        (GrammarFamily::TypeScript, "statement_block") => Some("typescript.block"),
        (GrammarFamily::JavaScript, "object") => Some("javascript.object"),
        (GrammarFamily::TypeScript, "object") => Some("typescript.object"),
        (GrammarFamily::TypeScript, "for_statement" | "for_in_statement") => Some("typescript.for"),
        (GrammarFamily::TypeScript, "catch_clause") => Some("typescript.catch"),
        (GrammarFamily::TypeScript, "switch_body") => Some("typescript.switch"),
        (GrammarFamily::TypeScript, "class_static_block") => Some("typescript.static_block"),
        (
            GrammarFamily::TypeScript,
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern",
        ) => Some("typescript.identifier"),
        (
            GrammarFamily::TypeScript,
            "function_expression"
            | "generator_function"
            | "arrow_function"
            | "function_type"
            | "constructor_type"
            | "call_signature"
            | "construct_signature",
        ) => Some("typescript.lambda"),
        (GrammarFamily::TypeScript, "generator_function_declaration") => {
            Some("typescript.function")
        }
        (GrammarFamily::TypeScript, "mapped_type_clause") => {
            Some("typescript.mapped_type_parameter")
        }
        (GrammarFamily::TypeScript, "index_signature") => Some("typescript.mapped_type"),
        (GrammarFamily::TypeScript, "infer_type") => Some("typescript.infer_parameter"),
        (GrammarFamily::TypeScript, "conditional_type") => Some("typescript.conditional"),
        (GrammarFamily::TypeScript, "type_identifier") => Some("typescript.type_identifier"),
        (GrammarFamily::TypeScript, "property_identifier") => {
            Some("typescript.property_identifier")
        }
        (GrammarFamily::TypeScript, "comment") => Some("typescript.comment"),
        (GrammarFamily::TypeScript, "string") => Some("typescript.string"),
        (GrammarFamily::TypeScript, "template_string") => Some("typescript.template"),
        (GrammarFamily::C, "translation_unit") => Some("c.file"),
        (GrammarFamily::C, "preproc_include") => Some("c.include"),
        (GrammarFamily::C, "function_definition") => Some("c.function"),
        (GrammarFamily::C, "declaration") => Some("c.declaration"),
        (GrammarFamily::C, "init_declarator") => Some("c.variable"),
        (GrammarFamily::C, "for_statement") => Some("c.for"),
        (GrammarFamily::C, "struct_specifier") => Some("c.struct"),
        (GrammarFamily::C, "union_specifier") => Some("c.union"),
        (GrammarFamily::C, "enum_specifier") => Some("c.enum"),
        (GrammarFamily::C, "type_definition") => Some("c.type"),
        (GrammarFamily::C, "preproc_def") => Some("c.macro"),
        (GrammarFamily::C, "preproc_function_def") => Some("c.function_macro"),
        (GrammarFamily::C, "preproc_if" | "preproc_ifdef") => Some("c.preprocessor_condition"),
        (GrammarFamily::C, "parameter_list") => Some("c.parameters"),
        (GrammarFamily::C, "compound_statement") => Some("c.block"),
        (GrammarFamily::C, "identifier") => Some("c.identifier"),
        (GrammarFamily::C, "field_identifier") => Some("c.field_identifier"),
        (GrammarFamily::C, "type_identifier") => Some("c.type_identifier"),
        (GrammarFamily::C, "comment") => Some("c.comment"),
        (GrammarFamily::C, "string_literal") => Some("c.string"),
        (GrammarFamily::C, "concatenated_string") => Some("c.concatenated_string"),
        (GrammarFamily::Cuda, "translation_unit") => Some("cuda.file"),
        (GrammarFamily::Cuda, "namespace_definition") => Some("cuda.namespace"),
        (GrammarFamily::Cuda, "function_definition") => Some("cuda.function"),
        (GrammarFamily::Cuda, "declaration") => Some("cuda.declaration"),
        (GrammarFamily::Cuda, "field_declaration") => Some("cuda.function"),
        (GrammarFamily::Cuda, "class_specifier") => Some("cuda.class"),
        (GrammarFamily::Cuda, "struct_specifier") => Some("cuda.struct"),
        (GrammarFamily::Cuda, "union_specifier") => Some("cuda.union"),
        (GrammarFamily::Cuda, "enum_specifier") => Some("cuda.enum"),
        (GrammarFamily::Cuda, "type_definition") => Some("cuda.type"),
        (GrammarFamily::Cuda, "template_declaration") => Some("cuda.template"),
        (GrammarFamily::Cuda, "preproc_include") => Some("cuda.include"),
        (GrammarFamily::Cuda, "preproc_def") => Some("cuda.macro"),
        (GrammarFamily::Cuda, "preproc_function_def") => Some("cuda.function_macro"),
        (GrammarFamily::Cuda, "preproc_params") => Some("cuda.preprocessor_parameters"),
        (GrammarFamily::Cuda, "preproc_if" | "preproc_ifdef") => {
            Some("cuda.preprocessor_condition")
        }
        (GrammarFamily::Cuda, "parameter_declaration") => Some("cuda.parameter"),
        (GrammarFamily::Cuda, "parameter_list") => Some("cuda.parameters"),
        (GrammarFamily::Cuda, "template_parameter_list") => Some("cuda.template_parameters"),
        (GrammarFamily::Cuda, "compound_statement") => Some("cuda.block"),
        (GrammarFamily::Cuda, "declaration_list") => Some("cuda.declaration_list"),
        (GrammarFamily::Cuda, "identifier") => Some("cuda.identifier"),
        (GrammarFamily::Cuda, "field_identifier") => Some("cuda.field_identifier"),
        (GrammarFamily::Cuda, "type_identifier") => Some("cuda.type_identifier"),
        (GrammarFamily::Cuda, "namespace_identifier") => Some("cuda.namespace_identifier"),
        (GrammarFamily::Cuda, "comment") => Some("cuda.comment"),
        (GrammarFamily::Cuda, "string_literal") => Some("cuda.string"),
        (GrammarFamily::Cuda, "raw_string_literal") => Some("cuda.raw_string"),
        (GrammarFamily::Cuda, "concatenated_string") => Some("cuda.concatenated_string"),
        (GrammarFamily::Cpp, "function_declarator") => Some("cpp.cuda_owned_function"),
        (GrammarFamily::Cuda, "function_declarator") => Some("cuda.owned_function"),
        (GrammarFamily::Cpp, "translation_unit") => Some("cpp.file"),
        (GrammarFamily::Cpp, "namespace_definition") => Some("cpp.namespace"),
        (GrammarFamily::Cpp, "function_definition") => Some("cpp.function"),
        (GrammarFamily::Cpp, "declaration") => Some("cpp.declaration"),
        (GrammarFamily::Cpp, "field_declaration") => Some("cpp.function"),
        (GrammarFamily::Cpp, "class_specifier") => Some("cpp.class"),
        (GrammarFamily::Cpp, "struct_specifier") => Some("cpp.struct"),
        (GrammarFamily::Cpp, "union_specifier") => Some("cpp.union"),
        (GrammarFamily::Cpp, "enum_specifier") => Some("cpp.enum"),
        (GrammarFamily::Cpp, "type_definition") => Some("cpp.type"),
        (GrammarFamily::Cpp, "template_declaration") => Some("cpp.template"),
        (GrammarFamily::Cpp, "preproc_include") => Some("cpp.include"),
        (GrammarFamily::Cpp, "preproc_def") => Some("cpp.macro"),
        (GrammarFamily::Cpp, "preproc_function_def") => Some("cpp.function_macro"),
        (GrammarFamily::Cpp, "preproc_params") => Some("cpp.preprocessor_parameters"),
        (GrammarFamily::Cpp, "preproc_if" | "preproc_ifdef") => Some("cpp.preprocessor_condition"),
        (GrammarFamily::Cpp, "parameter_declaration") => Some("cpp.const_reference_parameter"),
        (GrammarFamily::Cpp, "parameter_list") => Some("cpp.parameters"),
        (GrammarFamily::Cpp, "template_parameter_list") => Some("cpp.template_parameters"),
        (GrammarFamily::Cpp, "compound_statement") => Some("cpp.block"),
        (GrammarFamily::Cpp, "declaration_list") => Some("cpp.declaration_list"),
        (GrammarFamily::Cpp, "identifier") => Some("cpp.identifier"),
        (GrammarFamily::Cpp, "field_identifier") => Some("cpp.field_identifier"),
        (GrammarFamily::Cpp, "type_identifier") => Some("cpp.type_identifier"),
        (GrammarFamily::Cpp, "namespace_identifier") => Some("cpp.namespace_identifier"),
        (GrammarFamily::Cpp, "nested_namespace_specifier") => Some("cpp.namespace_path"),
        (GrammarFamily::Cpp, "comment") => Some("cpp.comment"),
        (GrammarFamily::Cpp, "string_literal") => Some("cpp.string"),
        (GrammarFamily::Cpp, "raw_string_literal") => Some("cpp.raw_string"),
        (GrammarFamily::Cpp, "concatenated_string") => Some("cpp.concatenated_string"),
        (GrammarFamily::CSharp, "compilation_unit") => Some("csharp.file"),
        (GrammarFamily::CSharp, "namespace_declaration") => Some("csharp.namespace"),
        (GrammarFamily::CSharp, "file_scoped_namespace_declaration") => {
            Some("csharp.file_namespace")
        }
        (GrammarFamily::CSharp, "class_declaration") => Some("csharp.class"),
        (GrammarFamily::CSharp, "interface_declaration") => Some("csharp.interface"),
        (GrammarFamily::CSharp, "struct_declaration") => Some("csharp.struct"),
        (GrammarFamily::CSharp, "record_declaration") => Some("csharp.record"),
        (GrammarFamily::CSharp, "enum_declaration") => Some("csharp.enum"),
        (GrammarFamily::CSharp, "delegate_declaration") => Some("csharp.delegate"),
        (GrammarFamily::CSharp, "method_declaration") => Some("csharp.method"),
        (GrammarFamily::CSharp, "constructor_declaration") => Some("csharp.constructor"),
        (GrammarFamily::CSharp, "property_declaration") => Some("csharp.property"),
        (GrammarFamily::CSharp, "field_declaration") => Some("csharp.field"),
        (GrammarFamily::CSharp, "using_directive") => Some("csharp.using"),
        (GrammarFamily::CSharp, "parameter") => Some("csharp.parameter"),
        (GrammarFamily::CSharp, "parameter_list") => Some("csharp.parameters"),
        (GrammarFamily::CSharp, "type_parameter_list") => Some("csharp.type_parameters"),
        (GrammarFamily::CSharp, "block") => Some("csharp.block"),
        (GrammarFamily::CSharp, "identifier") => Some("csharp.identifier"),
        (GrammarFamily::CSharp, "comment") => Some("csharp.comment"),
        (GrammarFamily::CSharp, "string_literal") => Some("csharp.string"),
        (GrammarFamily::CSharp, "verbatim_string_literal") => Some("csharp.verbatim_string"),
        (GrammarFamily::CSharp, "raw_string_literal") => Some("csharp.raw_string"),
        (GrammarFamily::CSharp, "interpolated_string_expression") => {
            Some("csharp.interpolated_string")
        }
        (GrammarFamily::Kotlin, "source_file") => Some("kotlin.file"),
        (GrammarFamily::Kotlin, "package_header") => Some("kotlin.package"),
        (GrammarFamily::Kotlin, "class_declaration") => Some("kotlin.class"),
        (GrammarFamily::Kotlin, "object_declaration") => Some("kotlin.object"),
        (GrammarFamily::Kotlin, "function_declaration") => Some("kotlin.function"),
        (GrammarFamily::Kotlin, "property_declaration") => Some("kotlin.property"),
        (GrammarFamily::Kotlin, "parameter") => Some("kotlin.parameter"),
        (GrammarFamily::Kotlin, "import") => Some("kotlin.import"),
        (GrammarFamily::Kotlin, "function_value_parameters") => Some("kotlin.parameters"),
        (GrammarFamily::Kotlin, "type_parameters") => Some("kotlin.type_parameters"),
        (GrammarFamily::Kotlin, "class_parameters") => Some("kotlin.class_parameters"),
        (GrammarFamily::Kotlin, "block") => Some("kotlin.block"),
        (GrammarFamily::Kotlin, "class_body") => Some("kotlin.class_body"),
        (GrammarFamily::Kotlin, "identifier") => Some("kotlin.identifier"),
        (GrammarFamily::Kotlin, "qualified_identifier") => Some("kotlin.qualified_identifier"),
        (GrammarFamily::Kotlin, "line_comment") => Some("kotlin.line_comment"),
        (GrammarFamily::Kotlin, "block_comment") => Some("kotlin.block_comment"),
        (GrammarFamily::Kotlin, "string_literal") => Some("kotlin.string"),
        (GrammarFamily::Kotlin, "multiline_string_literal") => Some("kotlin.multiline_string"),
        (GrammarFamily::Php, "program") => Some("php.program"),
        (GrammarFamily::Php, "namespace_definition") => Some("php.namespace"),
        (GrammarFamily::Php, "class_declaration") => Some("php.class"),
        (GrammarFamily::Php, "interface_declaration") => Some("php.interface"),
        (GrammarFamily::Php, "trait_declaration") => Some("php.trait"),
        (GrammarFamily::Php, "enum_declaration") => Some("php.enum"),
        (GrammarFamily::Php, "function_definition") => Some("php.function"),
        (GrammarFamily::Php, "function_call_expression") => Some("php.function_call"),
        (GrammarFamily::Php, "method_declaration") => Some("php.method"),
        (GrammarFamily::Php, "property_declaration") => Some("php.property"),
        (GrammarFamily::Php, "const_declaration") => Some("php.constant"),
        (GrammarFamily::Php, "namespace_use_declaration") => Some("php.namespace_use"),
        (GrammarFamily::Php, "include_expression") => Some("php.include"),
        (GrammarFamily::Php, "include_once_expression") => Some("php.include_once"),
        (GrammarFamily::Php, "require_expression") => Some("php.require"),
        (GrammarFamily::Php, "require_once_expression") => Some("php.require_once"),
        (GrammarFamily::Php, "formal_parameters") => Some("php.parameters"),
        (GrammarFamily::Php, "compound_statement") => Some("php.block"),
        (GrammarFamily::Php, "declaration_list") => Some("php.declaration_list"),
        (GrammarFamily::Php, "name") => Some("php.name"),
        (GrammarFamily::Php, "qualified_name") => Some("php.qualified_name"),
        (GrammarFamily::Php, "variable_name") => Some("php.variable_name"),
        (GrammarFamily::Php, "comment") => Some("php.comment"),
        (GrammarFamily::Php, "string") => Some("php.string"),
        (GrammarFamily::Php, "encapsed_string") => Some("php.encapsed_string"),
        (GrammarFamily::Php, "nowdoc_string") => Some("php.nowdoc_string"),
        _ => None,
    }
}

impl QueryPackRegistry {
    #[cfg(test)]
    pub(crate) fn uninitialized_for_test() -> Self {
        Self::catalogue()
    }

    pub(crate) fn audited() -> Result<&'static Self, GrammarFamily> {
        let registry = Self::deferred();
        let cancellation = Cancellation::new();
        for (family, entry) in &registry.packs {
            entry.load(&cancellation).map_err(|_| *family)?;
        }
        registry
            .typescript_tsx
            .load(&cancellation)
            .map_err(|_| GrammarFamily::TypeScript)?;
        registry
            .cpp_cuda
            .load(&cancellation)
            .map_err(|_| GrammarFamily::Cpp)?;
        registry
            .slang_glsl
            .load(&cancellation)
            .map_err(|_| GrammarFamily::Slang)?;
        Ok(registry)
    }

    pub(crate) fn deferred() -> &'static Self {
        // Native query analysis is expensive (see benches/provider_startup.rs).
        // A fresh isolated request must not compile unrelated languages. Only
        // immutable built-in queries and their deterministic failures are shared;
        // source trees, cursors and caller budgets remain provider-owned.
        static REGISTRY: OnceLock<QueryPackRegistry> = OnceLock::new();
        REGISTRY.get_or_init(Self::catalogue)
    }

    fn catalogue() -> Self {
        let mut packs = Vec::with_capacity(120);
        for (family, source) in [
            (
                GrammarFamily::Clojure,
                include_str!("../queries/clojure.scm"),
            ),
            (GrammarFamily::Racket, include_str!("../queries/racket.scm")),
            (
                GrammarFamily::Graphql,
                include_str!("../queries/graphql.scm"),
            ),
            (GrammarFamily::Elixir, include_str!("../queries/elixir.scm")),
            (GrammarFamily::Capnp, include_str!("../queries/capnp.scm")),
            (GrammarFamily::Rust, include_str!("../queries/rust.scm")),
            (GrammarFamily::Python, include_str!("../queries/python.scm")),
            (GrammarFamily::Gyp, include_str!("../queries/gyp.scm")),
            (GrammarFamily::Abap, include_str!("../queries/abap.scm")),
            (GrammarFamily::VbNet, include_str!("../queries/vbnet.scm")),
            (
                GrammarFamily::ActionScript,
                include_str!("../queries/actionscript.scm"),
            ),
            (GrammarFamily::Vento, include_str!("../queries/vento.scm")),
            (GrammarFamily::Hack, include_str!("../queries/hack.scm")),
            (
                GrammarFamily::JavaScript,
                concat!(
                    include_str!("../queries/javascript.scm"),
                    "\n",
                    include_str!("../queries/jsx.scm")
                ),
            ),
            (GrammarFamily::Java, include_str!("../queries/java.scm")),
            (GrammarFamily::Apex, include_str!("../queries/apex.scm")),
            (GrammarFamily::Go, include_str!("../queries/go.scm")),
            (
                GrammarFamily::TypeScript,
                include_str!("../queries/typescript.scm"),
            ),
            (GrammarFamily::C, include_str!("../queries/c.scm")),
            (GrammarFamily::Cpp, include_str!("../queries/cpp.scm")),
            (GrammarFamily::Cuda, include_str!("../queries/cuda.scm")),
            (GrammarFamily::CSharp, include_str!("../queries/csharp.scm")),
            (GrammarFamily::Kotlin, include_str!("../queries/kotlin.scm")),
            (GrammarFamily::Php, include_str!("../queries/php.scm")),
            (GrammarFamily::Lua, include_str!("../queries/lua.scm")),
            (GrammarFamily::Ruby, include_str!("../queries/ruby.scm")),
            (GrammarFamily::Swift, include_str!("../queries/swift.scm")),
            (GrammarFamily::Css, include_str!("../queries/css.scm")),
            (GrammarFamily::Bash, include_str!("../queries/bash.scm")),
            (GrammarFamily::Json, include_str!("../queries/json.scm")),
            (GrammarFamily::Jsonc, include_str!("../queries/json.scm")),
            (
                GrammarFamily::JsonSchema,
                include_str!("../queries/json_schema.scm"),
            ),
            (GrammarFamily::Toml, include_str!("../queries/toml.scm")),
            (
                GrammarFamily::Protobuf,
                include_str!("../queries/protobuf.scm"),
            ),
            (GrammarFamily::Thrift, include_str!("../queries/thrift.scm")),
            (GrammarFamily::Yaml, include_str!("../queries/yaml.scm")),
            (GrammarFamily::Html, include_str!("../queries/html.scm")),
            (GrammarFamily::Astro, include_str!("../queries/astro.scm")),
            (GrammarFamily::Svelte, include_str!("../queries/svelte.scm")),
            (GrammarFamily::Slang, include_str!("../queries/slang.scm")),
            (
                GrammarFamily::ObjectiveC,
                include_str!("../queries/objective_c.scm"),
            ),
            (
                GrammarFamily::Markdown,
                include_str!("../queries/markdown.scm"),
            ),
            (GrammarFamily::Sql, include_str!("../queries/sql.scm")),
            (GrammarFamily::R, include_str!("../queries/r.scm")),
            (GrammarFamily::Nix, include_str!("../queries/nix.scm")),
            (GrammarFamily::Matlab, include_str!("../queries/matlab.scm")),
            (GrammarFamily::Perl, include_str!("../queries/perl.scm")),
            (GrammarFamily::Groovy, include_str!("../queries/groovy.scm")),
            (
                GrammarFamily::Haskell,
                include_str!("../queries/haskell.scm"),
            ),
            (GrammarFamily::FSharp, include_str!("../queries/fsharp.scm")),
            (
                GrammarFamily::Fortran,
                include_str!("../queries/fortran.scm"),
            ),
            (GrammarFamily::PlSql, include_str!("../queries/plsql.scm")),
            (GrammarFamily::Sas, include_str!("../queries/sas.scm")),
            (GrammarFamily::Glsl, include_str!("../queries/glsl.scm")),
            (GrammarFamily::Hlsl, include_str!("../queries/hlsl.scm")),
            (GrammarFamily::Wgsl, include_str!("../queries/wgsl.scm")),
            (GrammarFamily::Wesl, include_str!("../queries/wesl.scm")),
            (
                GrammarFamily::TypeSpec,
                include_str!("../queries/typespec.scm"),
            ),
            (GrammarFamily::Sparql, include_str!("../queries/sparql.scm")),
            (GrammarFamily::N3, include_str!("../queries/n3.scm")),
            (
                GrammarFamily::NTriples,
                include_str!("../queries/ntriples.scm"),
            ),
            (GrammarFamily::Dql, include_str!("../queries/dql.scm")),
            (GrammarFamily::NQuads, include_str!("../queries/nquads.scm")),
            (
                GrammarFamily::NQuadsDgraph,
                include_str!("../queries/nquads-dgraph.scm"),
            ),
            (GrammarFamily::Trig, include_str!("../queries/trig.scm")),
            (GrammarFamily::Turtle, include_str!("../queries/turtle.scm")),
            (GrammarFamily::Ron, include_str!("../queries/ron.scm")),
            (GrammarFamily::Xml, include_str!("../queries/xml.scm")),
            (GrammarFamily::Dtd, include_str!("../queries/dtd.scm")),
            (GrammarFamily::CMake, include_str!("../queries/cmake.scm")),
            (GrammarFamily::Coq, include_str!("../queries/coq.scm")),
            (GrammarFamily::Julia, include_str!("../queries/julia.scm")),
            (GrammarFamily::Eiffel, include_str!("../queries/eiffel.scm")),
            (GrammarFamily::V, include_str!("../queries/v.scm")),
            (GrammarFamily::Vhdl, include_str!("../queries/vhdl.scm")),
            (GrammarFamily::Ada, include_str!("../queries/ada.scm")),
            (GrammarFamily::Zig, include_str!("../queries/zig.scm")),
            (GrammarFamily::Hcl, include_str!("../queries/hcl.scm")),
            (
                GrammarFamily::StandardMl,
                include_str!("../queries/standard_ml.scm"),
            ),
            (
                GrammarFamily::Wat,
                include_str!("../queries/webassembly.scm"),
            ),
            (
                GrammarFamily::Dockerfile,
                include_str!("../queries/dockerfile.scm"),
            ),
            (
                GrammarFamily::Coffeescript,
                include_str!("../queries/coffeescript.scm"),
            ),
            (
                GrammarFamily::Wolfram,
                include_str!("../queries/wolfram.scm"),
            ),
            (GrammarFamily::Idris, include_str!("../queries/idris.scm")),
            (GrammarFamily::Sed, include_str!("../queries/sed.scm")),
            (GrammarFamily::Pug, include_str!("../queries/pug.scm")),
            (GrammarFamily::Erb, include_str!("../queries/erb.scm")),
            (GrammarFamily::Nushell, include_str!("../queries/nu.scm")),
            (GrammarFamily::Liquid, include_str!("../queries/liquid.scm")),
            (
                GrammarFamily::Handlebars,
                include_str!("../queries/handlebars.scm"),
            ),
            (GrammarFamily::Lean, include_str!("../queries/lean.scm")),
            (GrammarFamily::Meson, include_str!("../queries/meson.scm")),
            (GrammarFamily::Chapel, include_str!("../queries/chapel.scm")),
            (
                GrammarFamily::Gdscript,
                include_str!("../queries/gdscript.scm"),
            ),
            (
                GrammarFamily::Jsonnet,
                include_str!("../queries/jsonnet.scm"),
            ),
            (GrammarFamily::Q, include_str!("../queries/q.scm")),
            (GrammarFamily::Llvm, include_str!("../queries/llvm.scm")),
            (
                GrammarFamily::Starlark,
                include_str!("../queries/starlark.scm"),
            ),
            (GrammarFamily::Qsharp, include_str!("../queries/qsharp.scm")),
            (GrammarFamily::Mojo, include_str!("../queries/mojo.scm")),
            (GrammarFamily::Haxe, include_str!("../queries/haxe.scm")),
            (GrammarFamily::Qml, include_str!("../queries/qml.scm")),
            (GrammarFamily::Ring, include_str!("../queries/ring.scm")),
            (GrammarFamily::Hare, include_str!("../queries/hare.scm")),
            (
                GrammarFamily::Modelica,
                include_str!("../queries/modelica.scm"),
            ),
            (GrammarFamily::D, include_str!("../queries/d.scm")),
            (GrammarFamily::Cue, include_str!("../queries/cue.scm")),
            (
                GrammarFamily::Crystal,
                include_str!("../queries/crystal.scm"),
            ),
            (GrammarFamily::Pony, include_str!("../queries/pony.scm")),
            (GrammarFamily::Fish, include_str!("../queries/fish.scm")),
            (GrammarFamily::Nim, include_str!("../queries/nim.scm")),
            (GrammarFamily::Verilog, include_str!("../queries/hdl.scm")),
            (
                GrammarFamily::SystemVerilog,
                include_str!("../queries/hdl.scm"),
            ),
            (GrammarFamily::Pascal, include_str!("../queries/pascal.scm")),
            (
                GrammarFamily::Assembly,
                include_str!("../queries/assembly.scm"),
            ),
            (
                GrammarFamily::CommonLisp,
                include_str!("../queries/common_lisp.scm"),
            ),
            (GrammarFamily::Scheme, include_str!("../queries/scheme.scm")),
            (GrammarFamily::Ocaml, include_str!("../queries/ocaml.scm")),
            (
                GrammarFamily::OcamlInterface,
                include_str!("../queries/ocaml-interface.scm"),
            ),
            (
                GrammarFamily::FSharpSignature,
                include_str!("../queries/fsharp_signature.scm"),
            ),
            (
                GrammarFamily::CobolFixed,
                include_str!("../queries/cobol.scm"),
            ),
            (
                GrammarFamily::CobolFree,
                include_str!("../queries/cobol.scm"),
            ),
            (GrammarFamily::Vba, include_str!("../queries/vba.scm")),
            (
                GrammarFamily::VisualBasicClassic,
                include_str!("../queries/vba.scm"),
            ),
            (GrammarFamily::Scala, include_str!("../queries/scala.scm")),
            (GrammarFamily::Dart, include_str!("../queries/dart.scm")),
            (
                GrammarFamily::PowerShell,
                include_str!("../queries/powershell.scm"),
            ),
            (
                GrammarFamily::Solidity,
                include_str!("../queries/solidity.scm"),
            ),
        ] {
            packs.push((family, QueryPackEntry::new(family, family, source)));
        }
        packs.sort_by_key(|(family, _)| *family);
        let typescript_tsx = QueryPackEntry::new(
            GrammarFamily::TypeScript,
            GrammarFamily::JavaScript,
            concat!(
                include_str!("../queries/typescript.scm"),
                "\n",
                include_str!("../queries/jsx.scm")
            ),
        );
        Self {
            packs,
            typescript_tsx,
            slang_glsl: QueryPackEntry::new(
                GrammarFamily::Slang,
                GrammarFamily::Glsl,
                include_str!("../queries/slang.scm"),
            ),
            cpp_cuda: QueryPackEntry::new(
                GrammarFamily::Cpp,
                GrammarFamily::Cuda,
                include_str!("../queries/cpp.scm"),
            ),
        }
    }

    fn entry(&self, family: GrammarFamily) -> Option<&QueryPackEntry> {
        self.packs
            .binary_search_by_key(&family, |(registered, _)| *registered)
            .ok()
            .and_then(|index| self.packs.get(index))
            .map(|(_, pack)| pack)
    }

    pub(crate) fn contains(&self, family: GrammarFamily) -> bool {
        self.entry(family).is_some()
    }

    #[cfg(test)]
    pub(crate) fn get(&self, family: GrammarFamily) -> Result<&QueryPack, QueryPackError> {
        self.get_for_native(family, family, &Cancellation::new())
    }

    pub(crate) const fn len(&self) -> usize {
        self.packs.len() + 3
    }

    #[cfg(test)]
    pub(crate) fn get_for_source(
        &self,
        family: GrammarFamily,
        path: &str,
        cancellation: &Cancellation,
    ) -> Result<&QueryPack, QueryPackError> {
        self.get_for_native(
            family,
            crate::registry::native_family_for_source(family, path),
            cancellation,
        )
    }

    pub(crate) fn get_for_tree(
        &self,
        family: GrammarFamily,
        native: GrammarFamily,
        tree: &tree_sitter::Tree,
        cancellation: &Cancellation,
    ) -> Result<&QueryPack, QueryPackError> {
        let native = if family == GrammarFamily::Slang {
            crate::runtime::slang_source::native_family(tree.root_node())
                .ok_or(QueryPackError::Missing { family, native })?
        } else {
            native
        };
        self.get_for_native(family, native, cancellation)
    }

    pub(crate) fn get_for_native(
        &self,
        family: GrammarFamily,
        native: GrammarFamily,
        cancellation: &Cancellation,
    ) -> Result<&QueryPack, QueryPackError> {
        cancellation.check()?;
        let entry = if family == GrammarFamily::TypeScript && native == GrammarFamily::JavaScript {
            Some(&self.typescript_tsx)
        } else if family == GrammarFamily::Cpp && native == GrammarFamily::Cuda {
            Some(&self.cpp_cuda)
        } else if family == GrammarFamily::Slang && native == GrammarFamily::Glsl {
            Some(&self.slang_glsl)
        } else if family == native {
            self.entry(family)
        } else {
            None
        };
        entry
            .ok_or(QueryPackError::Missing { family, native })?
            .load(cancellation)
    }

    pub(crate) fn initialized_count(&self) -> usize {
        self.packs
            .iter()
            .map(|(_, entry)| entry)
            .chain([&self.typescript_tsx, &self.cpp_cuda, &self.slang_glsl])
            .filter(|entry| entry.compiled.get().is_some())
            .count()
    }

    pub(crate) fn initialized_pattern_count(&self) -> usize {
        self.packs
            .iter()
            .map(|(_, entry)| entry)
            .chain([&self.typescript_tsx, &self.cpp_cuda, &self.slang_glsl])
            .filter_map(|entry| entry.compiled.get().and_then(|result| result.as_ref().ok()))
            .map(|pack| pack.identity_query.pattern_count())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparql_pack_loads_distinct_native_query_and_update_units() {
        let registry = crate::GrammarRegistry::audited().expect("native registry");
        let descriptor = registry
            .get(GrammarFamily::Sparql)
            .expect("SPARQL registered");
        assert_eq!(descriptor.language().as_str(), "sparql");
        assert_ne!(
            descriptor.parser_sha256(),
            registry.get(GrammarFamily::N3).unwrap().parser_sha256()
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Sparql))
            .unwrap();
        let source = b"PREFIX ex: <urn:example:>\nSELECT ?s WHERE { ?s ex:p ?o . }\nINSERT DATA { ex:s ex:p ex:o . }\n";
        let tree = parser.parse(source, None).expect("native SPARQL parse");
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().kind(), "unit");
        assert_eq!(tree.root_node().end_byte(), source.len());
        let pack = QueryPack::compile(GrammarFamily::Sparql, include_str!("../queries/sparql.scm"))
            .unwrap();
        assert!(pack.identity_query.capture_names().contains(&"module"));
    }

    #[test]
    fn sparql_native_alias_owners_distinguish_projected_uses_and_subselects() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Sparql))
            .unwrap();
        let source = b"SELECT ?ordinary (1 AS # alias comment\r\n ?alias) WHERE { BIND(2 AS ?bound) { SELECT (3 AS ?alias) WHERE {} } }\r\nSELECT (4 AS ?alias) WHERE {}\r\n";
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let query = Query::new(
            &language_for(GrammarFamily::Sparql),
            "[(select_clause bound_variable: (var) @term) (bind bound_variable: (var) @term)]",
        )
        .unwrap();
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&query, tree.root_node(), source.as_slice());
        let mut aliases = Vec::new();
        let mut projected_uses = 0;
        while let Some(found) = matches.next() {
            for capture in found.captures {
                let node = capture.node;
                let mut previous = node.prev_sibling();
                while previous.is_some_and(|node| node.is_extra()) {
                    previous = previous.and_then(|node| node.prev_sibling());
                }
                if previous.is_some_and(|node| node.kind() == "AS") {
                    let mut owner = node.parent();
                    while owner
                        .is_some_and(|node| !matches!(node.kind(), "select_query" | "sub_select"))
                    {
                        owner = owner.and_then(|node| node.parent());
                    }
                    aliases.push((
                        &source[node.start_byte()..node.end_byte()],
                        node.parent().unwrap().kind(),
                        owner.unwrap().kind(),
                        owner.unwrap().start_byte(),
                    ));
                } else {
                    projected_uses += 1;
                }
            }
        }
        assert_eq!(projected_uses, 1);
        assert_eq!(aliases.len(), 4);
        assert_eq!(aliases.iter().filter(|entry| entry.1 == "bind").count(), 1);
        assert_eq!(
            aliases
                .iter()
                .filter(|entry| entry.2 == "sub_select")
                .count(),
            1
        );
        assert_eq!(
            aliases
                .iter()
                .filter(|entry| entry.0 == b"?alias")
                .map(|entry| entry.3)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
    }

    #[test]
    fn n3_pack_loads_distinct_native_formula_document() {
        let registry = crate::GrammarRegistry::audited().expect("native registry");
        let descriptor = registry.get(GrammarFamily::N3).expect("N3 registered");
        assert_eq!(descriptor.language().as_str(), "n3");
        assert_ne!(
            descriptor.parser_sha256(),
            registry.get(GrammarFamily::Turtle).unwrap().parser_sha256()
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::N3))
            .unwrap();
        let source = b"@prefix ex: <https://example.test/> .\n{ @forAll ex:x . ex:x ex:p true . } => { ex:x ex:q true . } .\n";
        let tree = parser.parse(source, None).expect("native N3 parse");
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().kind(), "n3_doc");
        assert_eq!(tree.root_node().end_byte(), source.len());
        let pack =
            QueryPack::compile(GrammarFamily::N3, include_str!("../queries/n3.scm")).unwrap();
        assert!(pack.identity_query.capture_names().contains(&"module"));
    }

    #[test]
    fn turtle_pack_loads_distinct_native_document() {
        let registry = crate::GrammarRegistry::audited().expect("native registry");
        let descriptor = registry
            .get(GrammarFamily::Turtle)
            .expect("Turtle registered");
        assert_eq!(descriptor.language().as_str(), "turtle");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Turtle))
            .expect("native grammar");
        let source = b"@prefix ex: <https://example.test/> .\nex:s ex:p ex:o .\n";
        let tree = parser.parse(source, None).expect("Turtle tree");
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().kind(), "document");
        assert_eq!(tree.root_node().end_byte(), source.len());
        let pack = QueryPack::compile(GrammarFamily::Turtle, include_str!("../queries/turtle.scm"))
            .expect("reviewed Turtle query");
        assert!(pack.identity_query.capture_names().contains(&"module"));
    }

    #[test]
    fn pascal_pack_compiles_with_only_written_source_captures() {
        let pack = QueryPack::compile(GrammarFamily::Pascal, include_str!("../queries/pascal.scm"))
            .expect("reviewed Pascal query matches the linked static grammar");
        let mut names = pack.identity_query.capture_names().to_vec();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "comment",
                "declaration",
                "definition",
                "expression",
                "module",
                "reference",
                "root",
                "scope",
                "signature",
                "string",
            ]
        );
        assert!(pack.roles_by_capture.iter().all(|role| !matches!(
            role,
            StructuralRole::Call | StructuralRole::CallName | StructuralRole::ScopedCall
        )));
    }

    #[test]
    fn reviewed_packs_compile_with_the_exact_closed_capture_contract() {
        let registry = QueryPackRegistry::audited().expect("reviewed packs compile");
        let grammars = crate::GrammarRegistry::audited().expect("native registry");
        let grammar_families = grammars
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.family())
            .collect::<std::collections::BTreeSet<_>>();
        let query_families = registry
            .packs
            .iter()
            .map(|(family, _)| *family)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(query_families.len(), registry.packs.len());
        assert_eq!(query_families, grammar_families);
        assert_eq!(registry.len(), grammar_families.len() + 3);
        assert_eq!(registry.initialized_count(), registry.len());

        for family in grammar_families {
            let pack = registry.get(family).expect("family has a query pack");
            let mut names = pack.identity_query.capture_names().to_vec();
            names.sort_unstable();
            let mut expected = EXPECTED_CAPTURES.to_vec();
            if matches!(family, GrammarFamily::Starlark | GrammarFamily::Jsonnet) {
                expected = vec![
                    "comment",
                    "declaration",
                    "definition",
                    "expression",
                    "module",
                    "reference",
                    "root",
                    "scope",
                    "signature",
                    "string",
                ];
            }
            if family == GrammarFamily::Llvm {
                expected = vec![
                    "comment",
                    "declaration",
                    "definition",
                    "expression",
                    "module",
                    "root",
                    "signature",
                ];
            }
            if family == GrammarFamily::Slang {
                expected = vec![
                    "comment",
                    "declaration",
                    "definition",
                    "expression",
                    "module",
                    "root",
                    "scope",
                    "signature",
                ];
            }
            if matches!(
                family,
                GrammarFamily::Capnp | GrammarFamily::Graphql | GrammarFamily::Elixir
            ) {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                if family == GrammarFamily::Elixir {
                    expected.retain(|name| *name != "reference");
                }
            }
            if family == GrammarFamily::TypeSpec {
                expected = vec![
                    "comment",
                    "declaration",
                    "definition",
                    "expression",
                    "module",
                    "root",
                ];
            }
            if matches!(
                family,
                GrammarFamily::Abap
                    | GrammarFamily::VbNet
                    | GrammarFamily::ActionScript
                    | GrammarFamily::Hack
                    | GrammarFamily::Vento
                    | GrammarFamily::Gyp
            ) {
                expected.retain(|name| {
                    !matches!(*name, "call" | "import" | "documentation" | "string")
                });
                if matches!(
                    family,
                    GrammarFamily::VbNet
                        | GrammarFamily::Gyp
                        | GrammarFamily::ActionScript
                        | GrammarFamily::Hack
                ) {
                    expected.retain(|name| *name != "reference");
                }
                if family == GrammarFamily::Gyp {
                    expected.retain(|name| *name != "scope");
                }
                if family == GrammarFamily::Abap {
                    expected.push("expression");
                }
            }
            if matches!(
                family,
                GrammarFamily::Dql
                    | GrammarFamily::NTriples
                    | GrammarFamily::NQuads
                    | GrammarFamily::NQuadsDgraph
            ) {
                expected = vec!["comment", "expression", "module", "root", "string"];
            }
            if family == GrammarFamily::Sparql {
                expected.retain(|name| {
                    matches!(
                        *name,
                        "root" | "module" | "declaration" | "definition" | "scope"
                    )
                });
            }
            if matches!(family, GrammarFamily::Trig | GrammarFamily::Turtle) {
                expected.retain(|name| {
                    matches!(
                        *name,
                        "root" | "module" | "declaration" | "definition" | "signature"
                    )
                });
            }
            if family == GrammarFamily::N3 {
                expected.retain(|name| {
                    matches!(
                        *name,
                        "root" | "module" | "declaration" | "definition" | "scope"
                    )
                });
            }
            if family == GrammarFamily::Erb {
                expected = vec!["comment", "expression", "module", "root", "string"];
            }
            if family == GrammarFamily::Nushell {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                expected.push("expression");
            }
            if family == GrammarFamily::Idris {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            }
            if family == GrammarFamily::Sed {
                expected.retain(|name| {
                    matches!(
                        *name,
                        "root"
                            | "module"
                            | "declaration"
                            | "definition"
                            | "reference"
                            | "signature"
                            | "comment"
                            | "string"
                    )
                });
            }
            if matches!(family, GrammarFamily::Wolfram | GrammarFamily::Lean) {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            }
            if family == GrammarFamily::Coq {
                expected
                    .retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
            }
            if matches!(family, GrammarFamily::Ocaml | GrammarFamily::OcamlInterface) {
                expected.retain(|name| *name != "import");
                if family == GrammarFamily::OcamlInterface {
                    expected.retain(|name| !matches!(*name, "call" | "reference"));
                }
                expected.push("expression");
            }
            if matches!(family, GrammarFamily::CobolFixed | GrammarFamily::CobolFree) {
                expected.retain(|name| !matches!(*name, "call" | "module" | "documentation"));
            }
            if family == GrammarFamily::Perl {
                expected.retain(|name| !matches!(*name, "call" | "import"));
            }
            if family == GrammarFamily::Fortran {
                expected.retain(|name| *name != "documentation");
                expected.push("expression");
            }
            if family == GrammarFamily::Dockerfile {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "documentation" | "module" | "scope" | "string"
                    )
                });
            }
            if family == GrammarFamily::Meson {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "documentation" | "module" | "scope"
                    )
                });
            }
            if family == GrammarFamily::Protobuf {
                expected.retain(|name| !matches!(*name, "call" | "documentation"));
                expected.push("expression");
            }

            if family == GrammarFamily::Thrift {
                expected.retain(|name| !matches!(*name, "call" | "documentation"));
            }

            if family == GrammarFamily::Wesl {
                expected.retain(|name| {
                    !matches!(*name, "call" | "documentation" | "import" | "string")
                });
                expected.push("expression");
            }
            if family == GrammarFamily::Wgsl {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "comment" | "documentation" | "import" | "string"
                    )
                });
                expected.push("expression");
            }
            if family == GrammarFamily::Apex {
                expected.retain(|name| *name != "import");
                expected.push("expression");
            }
            if family == GrammarFamily::Assembly {
                expected.retain(|name| {
                    !matches!(*name, "call" | "import" | "documentation" | "reference")
                });
                expected.push("expression");
            }
            if matches!(
                family,
                GrammarFamily::PlSql
                    | GrammarFamily::Sas
                    | GrammarFamily::Pascal
                    | GrammarFamily::Clojure
                    | GrammarFamily::Racket
                    | GrammarFamily::CommonLisp
                    | GrammarFamily::Scheme
                    | GrammarFamily::Glsl
                    | GrammarFamily::Hlsl
            ) {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                expected.push("expression");
            }
            if matches!(
                family,
                GrammarFamily::FSharp | GrammarFamily::FSharpSignature
            ) {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "comment" | "documentation" | "reference" | "string"
                    )
                });
            }
            if family == GrammarFamily::FSharp {
                expected.extend(["call", "expression", "reference"]);
            }
            if family == GrammarFamily::FSharpSignature {
                expected.push("expression");
            }
            if family == GrammarFamily::Matlab || family.is_classic_basic() {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
            }
            if family.is_classic_basic() {
                expected.push("expression");
            }
            if family == GrammarFamily::Markdown {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "reference" | "scope" | "comment" | "documentation"
                    )
                });
            }
            if matches!(family, GrammarFamily::Liquid | GrammarFamily::Handlebars) {
                expected
                    .retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
            }
            if family == GrammarFamily::Handlebars {
                expected.retain(|name| *name != "signature");
            }
            if family == GrammarFamily::Pug {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "reference" | "scope" | "documentation"
                    )
                });
            }
            if family == GrammarFamily::Yaml {
                expected.retain(|name| !matches!(*name, "call" | "import"));
            }
            if family == GrammarFamily::Xml {
                expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
            }
            if matches!(
                family,
                GrammarFamily::Eiffel | GrammarFamily::Verilog | GrammarFamily::SystemVerilog
            ) {
                expected.retain(|name| !matches!(*name, "import" | "scope" | "documentation"));
            }
            if matches!(
                family,
                GrammarFamily::CMake | GrammarFamily::Julia | GrammarFamily::V
            ) {
                expected.retain(|name| !matches!(*name, "scope" | "documentation"));
            }
            if family == GrammarFamily::CMake {
                expected.push("expression");
            }
            if family == GrammarFamily::Vhdl {
                expected
                    .retain(|name| !matches!(*name, "call" | "import" | "scope" | "documentation"));
            }
            if matches!(family, GrammarFamily::Cue | GrammarFamily::Hcl) {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "reference" | "documentation" | "signature"
                    )
                });
                expected.push("expression");
            }
            if matches!(
                family,
                GrammarFamily::Pony
                    | GrammarFamily::Crystal
                    | GrammarFamily::Zig
                    | GrammarFamily::D
            ) {
                expected.retain(|name| {
                    !matches!(*name, "call" | "import" | "reference" | "documentation")
                });
                expected.push("expression");
            }
            if family == GrammarFamily::Qml {
                expected.retain(|name| !matches!(*name, "reference" | "import" | "documentation"));
                expected.push("expression");
            }
            if matches!(
                family,
                GrammarFamily::Coffeescript
                    | GrammarFamily::Gdscript
                    | GrammarFamily::Chapel
                    | GrammarFamily::Q
                    | GrammarFamily::Qsharp
                    | GrammarFamily::StandardMl
                    | GrammarFamily::Wat
                    | GrammarFamily::Mojo
                    | GrammarFamily::Haxe
                    | GrammarFamily::Modelica
                    | GrammarFamily::Ring
                    | GrammarFamily::Hare
            ) {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                expected.push("expression");
            }
            if family == GrammarFamily::Wat {
                expected.retain(|name| *name != "module");
            }
            if family == GrammarFamily::Ada {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                expected.push("expression");
            }
            if family == GrammarFamily::Fish {
                expected.retain(|name| {
                    !matches!(*name, "call" | "import" | "reference" | "documentation")
                });
                expected.push("expression");
            }
            if matches!(
                family,
                GrammarFamily::JavaScript | GrammarFamily::Scala | GrammarFamily::PowerShell
            ) {
                expected.push("expression");
            }
            if family == GrammarFamily::Nim {
                expected.retain(|name| !matches!(*name, "call" | "import" | "documentation"));
                expected.push("expression");
            }
            if family == GrammarFamily::Dtd {
                expected.retain(|name| {
                    !matches!(
                        *name,
                        "call" | "import" | "scope" | "declaration" | "definition"
                    )
                });
            }
            if family == GrammarFamily::Html {
                expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
            }
            if matches!(family, GrammarFamily::Astro | GrammarFamily::Svelte) {
                expected.retain(|name| !matches!(*name, "call" | "import" | "reference" | "scope"));
            }
            if family == GrammarFamily::Sql {
                expected.retain(|name| !matches!(*name, "call" | "import" | "scope"));
            }
            if family == GrammarFamily::JsonSchema {
                expected.retain(|name| {
                    !matches!(*name, "call" | "import" | "comment" | "documentation")
                });
                expected.push("expression");
            }
            if family.is_json() || matches!(family, GrammarFamily::Toml | GrammarFamily::Ron) {
                expected
                    .retain(|name| !matches!(*name, "call" | "reference" | "signature" | "import"));
            }
            if matches!(
                family,
                GrammarFamily::Lua
                    | GrammarFamily::Ruby
                    | GrammarFamily::Bash
                    | GrammarFamily::R
                    | GrammarFamily::PowerShell
                    | GrammarFamily::Nix
            ) {
                expected.retain(|name| *name != "import");
            }
            if family == GrammarFamily::Css {
                expected.retain(|name| !matches!(*name, "call" | "reference" | "signature"));
                expected.push("scope_type");
            }
            if family == GrammarFamily::Rust {
                expected.extend(RUST_SPECIAL_CAPTURES);
                expected.sort_unstable();
            } else {
                if family == GrammarFamily::Swift {
                    expected.extend(["scope_trait", "scope_type"]);
                }
                if matches!(family, GrammarFamily::TypeScript | GrammarFamily::Python) {
                    expected.push("scope_type");
                }
                if family == GrammarFamily::ObjectiveC {
                    expected.extend(["definition_part", "scope_trait", "scope_type"]);
                }
                if family == GrammarFamily::Nix {
                    expected.extend(["definition_part", "expression"]);
                }
                if matches!(
                    family,
                    GrammarFamily::Perl
                        | GrammarFamily::Groovy
                        | GrammarFamily::Sql
                        | GrammarFamily::Python
                ) {
                    expected.push("expression");
                }
                if supports_terminal_call_name(family) {
                    expected.push(TERMINAL_CALL_NAME_CAPTURE);
                }
                if supports_test_attribute(family) {
                    expected.push("test_attribute");
                }
                expected.sort_unstable();
            }
            assert_eq!(names, expected, "capture contract differs for {family:?}");
            assert_eq!(pack.roles_by_capture.len(), expected.len());
        }
    }

    fn dockerfile_tree(source: &[u8], partial_end: Option<usize>) -> tree_sitter::Tree {
        let scope = tree_sitter_dockerfile::ScannerScope::begin((), |_| false).unwrap();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Dockerfile))
            .unwrap();
        if let Some(end) = partial_end {
            parser
                .set_included_ranges(&[tree_sitter::Range {
                    start_byte: 0,
                    end_byte: end,
                    start_point: tree_sitter::Point::new(0, 0),
                    end_point: tree_sitter::Point::new(1, 0),
                }])
                .unwrap();
        }
        let tree = parser.parse(source, None).unwrap();
        drop(parser);
        scope.finish().unwrap();
        tree
    }

    #[test]
    fn c_lexical_scopes_without_declarations_remain_required_identity_facts() {
        let source = b"void owned(void) { for (;;) { } }\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let registry = QueryPackRegistry::audited().unwrap();
        let pack = registry.get(GrammarFamily::C).unwrap();
        let candidates = pack
            .extract_identity(GrammarFamily::C, &tree, source, 4096, &Cancellation::new())
            .unwrap();
        let scopes: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.role == StructuralRole::Scope)
            .collect();
        assert_eq!(scopes.len(), 3);
        assert_eq!(
            scopes
                .iter()
                .filter(|scope| scope.syntax == "c.block")
                .count(),
            2
        );
        assert_eq!(
            scopes
                .iter()
                .filter(|scope| scope.syntax == "c.for")
                .count(),
            1
        );
        for scope in scopes {
            assert!(scope.required, "{}", scope.syntax);
            assert!(!candidates.iter().any(|candidate| {
                candidate.role == StructuralRole::Declaration
                    && scope.start <= candidate.start
                    && candidate.end <= scope.end
            }));
        }
    }

    #[test]
    fn dockerfile_required_copy_reference_survives_zero_optional_credit_exactly_once() {
        let source = b"FROM scratch AS base\nFROM scratch AS final\nCOPY --from=base /a /b\n";
        let tree = dockerfile_tree(source, None);
        assert!(!tree.root_node().has_error());
        let pack = QueryPackRegistry::audited()
            .unwrap()
            .get(GrammarFamily::Dockerfile)
            .unwrap();
        let identity = pack
            .extract_identity(
                GrammarFamily::Dockerfile,
                &tree,
                source,
                10000,
                &Cancellation::new(),
            )
            .unwrap();
        let copies: Vec<_> = identity
            .iter()
            .filter(|candidate| candidate.syntax == "dockerfile.copy_from")
            .collect();
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].role, StructuralRole::Reference);
        assert!(copies[0].required);
        assert_eq!(
            source.get(copies[0].start..copies[0].end),
            Some(b"base".as_slice())
        );
        let zero = pack
            .extract(
                GrammarFamily::Dockerfile,
                &tree,
                source,
                10000,
                0,
                &Cancellation::new(),
            )
            .unwrap();
        let full = pack
            .extract(
                GrammarFamily::Dockerfile,
                &tree,
                source,
                10000,
                10000,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(
            zero.candidates
                .iter()
                .filter(|candidate| candidate.required)
                .count(),
            identity.len()
        );
        assert_eq!(
            full.candidates
                .iter()
                .filter(|candidate| candidate.syntax == "dockerfile.copy_from")
                .count(),
            1
        );
        assert!(
            zero.candidates
                .iter()
                .any(|candidate| candidate.syntax == "dockerfile.copy_from" && candidate.required)
        );
        let mut names = pack.identity_query.capture_names().to_vec();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "comment",
                "declaration",
                "definition",
                "reference",
                "root",
                "signature"
            ]
        );
    }

    #[test]
    fn dockerfile_partial_native_input_cannot_certify_stage_or_copy_identity() {
        let source = b"FROM scratch AS base\nFROM scratch AS final\nCOPY --from=base /a /b\n";
        let first_line_end = source.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        let tree = dockerfile_tree(source, Some(first_line_end));
        let pack = QueryPackRegistry::audited()
            .unwrap()
            .get(GrammarFamily::Dockerfile)
            .unwrap();
        let identity = pack
            .extract_identity(
                GrammarFamily::Dockerfile,
                &tree,
                source,
                10000,
                &Cancellation::new(),
            )
            .unwrap();
        assert!(!identity.iter().any(|candidate| matches!(
            candidate.syntax,
            "dockerfile.stage" | "dockerfile.stage_alias" | "dockerfile.copy_from"
        )));
    }

    #[test]
    fn dockerfile_native_helper_refusal_retains_real_origin_without_partial_identities() {
        let source = b"FROM scratch AS base\nFROM scratch AS final\nCOPY --from=base /a /b\n";
        let tree = dockerfile_tree(source, None);
        let pack = QueryPackRegistry::audited()
            .unwrap()
            .get(GrammarFamily::Dockerfile)
            .unwrap();
        let cancellation = Cancellation::new();
        let mut issued = None;
        let mut emitted = Vec::new();
        let limit = pack
            .scan_query_with_refusal(
                &pack.identity_query,
                QueryInput {
                    family: GrammarFamily::Dockerfile,
                    tree: &tree,
                    source,
                    cancellation: &cancellation,
                    normalize_calls: false,
                },
                QueryScanLimits {
                    matches: 100,
                    captures: 100,
                    body_nodes: 0,
                },
                |candidate| {
                    emitted.push(candidate);
                    Ok(())
                },
                Some(&mut issued),
            )
            .unwrap();
        assert_eq!(limit, Some(QueryLimit::Capture));
        assert!(emitted.is_empty());
        let event = issued.unwrap();
        assert_eq!(
            event.details().origin(),
            "query-identity-dockerfile-captures-limit"
        );
        assert_eq!(
            (event.details().observed(), event.details().limit()),
            (None, None)
        );
        assert!(event.matches_error(&event.error()));
    }

    #[test]
    fn rust_complete_proof_context_keeps_the_same_bom_extent_as_its_root() {
        let source = "\u{feff}// Î» ðŸ˜€\nfn helper() {} fn run() { helper(); }\n".as_bytes();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Rust))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().start_byte(), 3);
        let registry = QueryPackRegistry::audited().unwrap();
        let extraction = registry
            .get(GrammarFamily::Rust)
            .unwrap()
            .extract(
                GrammarFamily::Rust,
                &tree,
                source,
                usize::MAX,
                usize::MAX,
                &Cancellation::new(),
            )
            .unwrap();
        for (role, syntax) in [
            (StructuralRole::Root, "rust.file"),
            (StructuralRole::Signature, "rust.proof_context"),
        ] {
            let candidates: Vec<_> = extraction
                .candidates
                .iter()
                .filter(|candidate| candidate.role == role && candidate.syntax == syntax)
                .collect();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].start..candidates[0].end, 0..source.len());
        }
        assert!(
            extraction.candidates.iter().any(|candidate| {
                candidate.role == StructuralRole::Signature
                    && candidate.syntax != "rust.proof_context"
                    && candidate.start > 3
            }),
            "only the whole-file proof context owns the BOM"
        );
    }

    #[test]
    fn optional_fact_credit_is_not_an_allocation_or_arithmetic_request() {
        let source = b"fn example() { first(); second(); }\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Rust))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let registry = QueryPackRegistry::audited().unwrap();
        let pack = registry.get(GrammarFamily::Rust).unwrap();
        let extract = |credit| {
            pack.extract(
                GrammarFamily::Rust,
                &tree,
                source,
                usize::MAX,
                credit,
                &Cancellation::new(),
            )
            .unwrap()
        };
        let unrestricted = extract(usize::MAX);
        assert_eq!(unrestricted.limit, None);
        assert_eq!(unrestricted.fact_limit, usize::MAX);
        assert!(
            unrestricted
                .candidates
                .iter()
                .filter(|candidate| !candidate.required)
                .count()
                > 1
        );
        let limited = extract(1);
        assert_eq!(limited.limit, Some(QueryLimit::Fact));
        let identity_only = extract(0);
        assert_eq!(limited.candidates.len(), identity_only.candidates.len() + 1);
        assert!(limited.candidates.starts_with(&identity_only.candidates));
        assert!(
            unrestricted
                .candidates
                .starts_with(&identity_only.candidates)
        );
        assert_eq!(
            limited
                .candidates
                .iter()
                .filter(|candidate| candidate.required)
                .count(),
            unrestricted
                .candidates
                .iter()
                .filter(|candidate| candidate.required)
                .count()
        );
    }

    #[test]
    fn dql_expressions_remain_mandatory_beyond_optional_fact_credit() {
        let source = include_bytes!("../../../native-grammars/dql/tests/fixtures/suite02.dql");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Dql))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let pack =
            QueryPack::compile(GrammarFamily::Dql, include_str!("../queries/dql.scm")).unwrap();
        let extract = |credit| {
            pack.extract(
                GrammarFamily::Dql,
                &tree,
                source,
                10_000,
                credit,
                &Cancellation::new(),
            )
            .unwrap()
        };
        let complete = extract(4096);
        let limited = extract(1);
        let required = |extraction: &QueryExtraction| {
            extraction
                .candidates
                .iter()
                .filter(|candidate| candidate.required)
                .map(|candidate| (candidate.start, candidate.end, candidate.syntax))
                .collect::<Vec<_>>()
        };
        assert_eq!(required(&limited), required(&complete));
        assert!(
            limited
                .candidates
                .iter()
                .filter(|candidate| candidate.role == StructuralRole::Expression)
                .count()
                > 100
        );
        assert!(
            limited
                .candidates
                .iter()
                .filter(|candidate| candidate.role == StructuralRole::Expression)
                .all(|candidate| candidate.required)
        );
    }

    #[test]
    fn mandatory_identity_scan_preserves_demand_beyond_the_optional_budget() {
        let mut source = b"fn first() {}\n".to_vec();
        source.extend(std::iter::repeat_n(b"fn repeated() {}\n".as_slice(), 256).flatten());
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Rust))
            .expect("Rust grammar loads");
        let tree = parser.parse(&source, None).expect("fixture parses");
        let registry = QueryPackRegistry::audited().expect("reviewed packs compile");
        let pack = registry
            .get(GrammarFamily::Rust)
            .expect("Rust query pack exists");

        let extraction = pack
            .extract(
                GrammarFamily::Rust,
                &tree,
                &source,
                10_000,
                1,
                &Cancellation::new(),
            )
            .expect("identity demand remains available for exact normalization");

        assert!(
            extraction
                .candidates
                .iter()
                .filter(|candidate| candidate.required)
                .count()
                > 1
        );
    }

    #[test]
    fn vba_compilation_headers_survive_optional_capture_pressure() {
        let source = b"#If First Then\nSub One()\nEnd Sub\n#ElseIf Second Then\n#Else\nSub Two()\nEnd Sub\n#End If\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Vba))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let registry = QueryPackRegistry::audited().unwrap();
        let extraction = registry
            .get(GrammarFamily::Vba)
            .unwrap()
            .extract(
                GrammarFamily::Vba,
                &tree,
                source,
                10_000,
                1,
                &Cancellation::new(),
            )
            .unwrap();
        for syntax in [
            "vba.compilation_if",
            "vba.compilation_elseif",
            "vba.compilation_else",
        ] {
            let headers: Vec<_> = extraction
                .candidates
                .iter()
                .filter(|candidate| candidate.syntax == syntax)
                .collect();
            assert!(!headers.is_empty(), "{syntax}");
            assert!(headers.iter().any(|header| header.required), "{syntax}");
        }
    }
}

#[cfg(test)]
mod file_root_bom_tests {
    use super::*;

    const SOURCE: &[u8] = b"\xef\xbb\xbf---\nconst {posts} = Astro.props;\n---\n{posts}\n";

    fn parsed(partial: bool) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Astro))
            .unwrap();
        if partial {
            parser
                .set_included_ranges(&[tree_sitter::Range {
                    start_byte: 3,
                    end_byte: SOURCE.len(),
                    start_point: tree_sitter::Point::new(0, 3),
                    end_point: tree_sitter::Point::new(4, 0),
                }])
                .unwrap();
        }
        let tree = parser.parse(SOURCE, None).unwrap();
        assert!(!tree.root_node().has_error());
        assert!(!tree.root_node().is_missing());
        assert_eq!(tree.root_node().start_byte(), 3);
        assert_eq!(tree.root_node().end_byte(), SOURCE.len());
        tree
    }

    #[test]
    fn complete_native_file_root_captures_include_only_the_known_bom_preamble() {
        let tree = parsed(false);
        let pack =
            QueryPack::compile(GrammarFamily::Astro, include_str!("../queries/astro.scm")).unwrap();
        let candidates = pack
            .extract_identity(
                GrammarFamily::Astro,
                &tree,
                SOURCE,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        for role in [StructuralRole::Root, StructuralRole::Module] {
            let roots: Vec<_> = candidates
                .iter()
                .filter(|item| item.role == role && item.syntax == "astro.file")
                .collect();
            assert_eq!(roots.len(), 1);
            assert_eq!(roots[0].start..roots[0].end, 0..SOURCE.len());
            assert!(roots[0].required);
        }
        let frontmatter: Vec<_> = candidates
            .iter()
            .filter(|item| item.syntax == "astro.frontmatter")
            .collect();
        assert_eq!(frontmatter.len(), 1);
        assert!(
            frontmatter[0].start >= 3,
            "a child capture cannot absorb the file preamble"
        );
        assert_eq!(
            &SOURCE[frontmatter[0].start..frontmatter[0].end],
            b"\nconst {posts} = Astro.props;"
        );
    }

    #[test]
    fn partial_native_ranges_do_not_expand_file_root_captures_across_a_bom() {
        let tree = parsed(true);
        let pack =
            QueryPack::compile(GrammarFamily::Astro, include_str!("../queries/astro.scm")).unwrap();
        let cancel = Cancellation::new();
        let candidates = pack
            .extract_identity(GrammarFamily::Astro, &tree, SOURCE, 16_384, &cancel)
            .unwrap();
        for role in [StructuralRole::Root, StructuralRole::Module] {
            let roots: Vec<_> = candidates
                .iter()
                .filter(|item| item.role == role && item.syntax == "astro.file")
                .collect();
            assert_eq!(roots.len(), 1);
            assert_eq!(roots[0].start..roots[0].end, 3..SOURCE.len());
        }
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(matches!(
            pack.extract_identity(GrammarFamily::Astro, &tree, SOURCE, 16_384, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
    }

    #[test]
    fn ruby_tiny_census_work_issues_identity_refusal_instead_of_generic_references() {
        let source = b"records = {}\nrecords[0] = 7\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_ruby::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let registry = QueryPackRegistry::audited().unwrap();
        let pack = registry.get(GrammarFamily::Ruby).unwrap();
        for body_nodes in [0, 1, 2] {
            let cancellation = Cancellation::new();
            let mut issued = None;
            let mut emitted = Vec::new();
            let limit = pack
                .scan_query_with_refusal(
                    &pack.identity_query,
                    QueryInput {
                        family: GrammarFamily::Ruby,
                        tree: &tree,
                        source,
                        cancellation: &cancellation,
                        normalize_calls: false,
                    },
                    QueryScanLimits {
                        matches: 100,
                        captures: 100,
                        body_nodes,
                    },
                    |candidate| {
                        emitted.push(candidate);
                        Ok(())
                    },
                    Some(&mut issued),
                )
                .unwrap();
            assert_eq!(limit, Some(QueryLimit::Capture));
            assert!(
                !emitted
                    .iter()
                    .any(|fact| fact.role == StructuralRole::Reference)
            );
            let event = issued.unwrap();
            assert_eq!(
                event.details().origin(),
                "query-identity-ruby-receiver-bindings-limit"
            );
            assert_eq!(event.details().unit(), "helper-allowance");
            assert_eq!(
                (event.details().observed(), event.details().limit()),
                (None, None)
            );
            assert!(IdentityRefusal::recognizes(&event.error()));
            assert!(event.matches_error(&event.error()));
            cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
            assert!(matches!(
                pack.scan_query_with_refusal(
                    &pack.identity_query,
                    QueryInput {
                        family: GrammarFamily::Ruby,
                        tree: &tree,
                        source,
                        cancellation: &cancellation,
                        normalize_calls: false,
                    },
                    QueryScanLimits {
                        matches: 100,
                        captures: 100,
                        body_nodes
                    },
                    |_| panic!("cancellation cannot retain facts"),
                    None
                ),
                Err(AdapterError::Cancelled { .. })
            ));
        }
    }
}

#[cfg(test)]
mod ruby_formal_receiver_retention_tests {
    use super::*;

    #[test]
    fn complete_original_receiver_and_method_header_belong_to_native_identity_partition() {
        const SOURCE: &[u8] =
            include_bytes!("../tests/fixtures/ruby_formal_receivers/html_helper.rb");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Ruby))
            .unwrap();
        let tree = parser.parse(SOURCE, None).unwrap();
        assert!(!tree.root_node().has_error());
        let registry = QueryPackRegistry::audited().unwrap();
        let pack = registry.get(GrammarFamily::Ruby).unwrap();
        let candidates = pack
            .extract_identity(
                GrammarFamily::Ruby,
                &tree,
                SOURCE,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        for (role, syntax, at) in [
            (
                StructuralRole::Reference,
                "ruby.formal_receiver",
                (1419, 1420),
            ),
            (StructuralRole::Signature, "ruby.method", (1368, 1391)),
        ] {
            let selected: Vec<_> = candidates
                .iter()
                .filter(|candidate| {
                    candidate.role == role
                        && candidate.syntax == syntax
                        && (candidate.start, candidate.end) == at
                })
                .collect();
            assert_eq!(selected.len(), 1, "exact {syntax}");
            assert!(selected[0].required);
        }
        assert!(
            !candidates
                .iter()
                .any(|candidate| candidate.role == StructuralRole::Reference
                    && candidate.syntax == "ruby.unproven_formal_receiver")
        );
    }
}

#[cfg(test)]
mod python_guarded_call_retention_tests {
    use super::*;

    #[test]
    fn full_original_guarded_reference_and_native_call_are_distinct_required_candidates() {
        const SOURCE: &[u8] = include_bytes!("../tests/fixtures/python_module_function/repl.py");
        let cancel = Cancellation::new();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Python))
            .unwrap();
        let tree = parser.parse(SOURCE, None).unwrap();
        assert!(!tree.root_node().has_error());
        let registry = QueryPackRegistry::audited().unwrap();
        let pack = registry.get(GrammarFamily::Python).unwrap();
        let identity = pack
            .extract_identity(GrammarFamily::Python, &tree, SOURCE, 16_384, &cancel)
            .unwrap();
        let wide = pack
            .extract(
                GrammarFamily::Python,
                &tree,
                SOURCE,
                16_384,
                16_384,
                &cancel,
            )
            .unwrap();
        for (role, syntax) in [
            (StructuralRole::Reference, "python.module_function"),
            (StructuralRole::Call, "python.call"),
        ] {
            let exact: Vec<_> = identity
                .iter()
                .filter(|candidate| {
                    candidate.role == role
                        && candidate.syntax == syntax
                        && (candidate.start, candidate.end) == (1810, 1814)
                })
                .collect();
            assert_eq!(exact.len(), 1, "one exact {role:?}");
            assert!(exact[0].required);
            assert!(
                wide.candidates
                    .iter()
                    .any(|candidate| candidate.same_fact(*exact[0]) && candidate.required)
            );
        }
        assert_eq!(
            identity
                .iter()
                .filter(|candidate| candidate.role == StructuralRole::Call)
                .count(),
            1,
            "other native Calls remain optional"
        );
        assert!(
            wide.candidates
                .iter()
                .filter(|candidate| candidate.role == StructuralRole::Call)
                .count()
                > 1
        );
        assert!(
            identity
                .iter()
                .all(|candidate| candidate.role != StructuralRole::Reference
                    || candidate.syntax != "python.module_function"
                    || (candidate.start, candidate.end) == (1810, 1814))
        );
    }
}
