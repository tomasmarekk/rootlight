//! Typed observations for constructions through a written default-function route.
//! These records describe compiler observations before any native graph join.

use serde::{Deserialize, Serialize};

use super::TypeScriptProgramRange;

/// One configured Program's shared routes and their written construction sites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionConstructions {
    /// Complete physical routes ordered by first referenced site.
    pub routes: Vec<TypeScriptProgramDefaultFunctionRoute>,
    /// Written sites ordered by source and callee offset.
    pub sites: Vec<TypeScriptProgramDefaultFunctionSite>,
}

/// The exact source coordinates of a bare construction and its local default import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionSite {
    /// Virtual absolute consumer path.
    pub source: String,
    /// Complete construction expression.
    pub construction: TypeScriptProgramRange,
    /// Written bare callee identifier.
    pub callee: TypeScriptProgramRange,
    /// Default import in the consumer.
    pub import: TypeScriptProgramDefaultFunctionImport,
    /// Zero-based position in the Program's physical route table.
    pub route: usize,
}

/// A written default ESM import linking a consumer or forwarding source to the next module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionImport {
    /// Complete import statement.
    pub statement: TypeScriptProgramRange,
    /// Quoted module literal.
    pub module_literal: TypeScriptProgramRange,
    /// Own local default name.
    pub local: TypeScriptProgramRange,
}

/// A nonempty sequence of physical default assignments ending in an ordinary function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionRoute {
    /// Module assignments in import order, with the function's module last.
    pub hops: Vec<TypeScriptProgramDefaultFunctionHop>,
    /// Authored terminal declaration and its body.
    pub target: TypeScriptProgramDefaultFunctionTarget,
}

/// The exact authored assignment, its underlying name, and any onward default import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionHop {
    /// Virtual absolute project source path.
    pub path: String,
    /// Complete top-level default export assignment.
    pub assignment: TypeScriptProgramRange,
    /// Wrapped assigned expression.
    pub expression: TypeScriptProgramRange,
    /// Underlying written identifier.
    pub operand: TypeScriptProgramRange,
    /// Exact spelling of the operand.
    pub name: String,
    /// Erased wrappers ordered outermost to innermost.
    pub wrappers: Vec<TypeScriptProgramDefaultFunctionWrapper>,
    /// Import whose local name is returned, omitted at the terminal hop.
    #[serde(
        default,
        deserialize_with = "super::optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub import: Option<TypeScriptProgramDefaultFunctionImport>,
    /// Exact next physical module path, omitted at the terminal hop.
    #[serde(
        default,
        deserialize_with = "super::optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub target: Option<String>,
}

/// TypeScript AST wrappers that leave the runtime operand unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeScriptProgramDefaultFunctionWrapper {
    /// Parentheses enclosing the operand.
    ParenthesizedExpression,
    /// A postfix `as` type assertion.
    AsExpression,
    /// An angle-bracket type assertion.
    TypeAssertionExpression,
    /// A postfix non-null assertion.
    NonNullExpression,
    /// A postfix `satisfies` type check.
    SatisfiesExpression,
}

/// The terminal ordinary function's exact declaration and own name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDefaultFunctionTarget {
    /// Virtual absolute project source containing the function.
    pub path: String,
    /// Full authored declaration.
    pub declaration: TypeScriptProgramRange,
    /// Own written value name.
    pub definition: TypeScriptProgramRange,
    /// Full authored body.
    pub body: TypeScriptProgramRange,
    /// Exact spelling of the definition.
    pub name: String,
}
