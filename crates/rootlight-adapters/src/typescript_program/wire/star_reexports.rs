//! Configured wildcard resolution across a complete one-hop barrel.
use super::{TypeScriptProgramExplicitInterfaceImport, TypeScriptProgramRange};
use serde::{Deserialize, Serialize};

/// An unaliased name selected from precisely one physical ambient Function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramStarFunctionReexport {
    /// Virtual absolute project consumer.
    pub source: String,
    /// Exact named field and written import.
    pub import: TypeScriptProgramExplicitInterfaceImport,
    /// All ordinary star branches in source order.
    pub barrel: TypeScriptProgramStarBarrel,
    /// Complete declaration including export modifiers and its written name.
    pub target: TypeScriptProgramAmbientFunction,
}

/// The configured physical barrel and its complete wildcard census.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramStarBarrel {
    /// Virtual absolute project source.
    pub path: String,
    /// Each written plain star, including branches proven absent.
    pub stars: Vec<TypeScriptProgramStarBranch>,
}

/// A plain authored wildcard statement and its selected module, if present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramStarBranch {
    /// Entire statement.
    pub statement: TypeScriptProgramRange,
    /// Quoted relative module source.
    pub module_literal: TypeScriptProgramRange,
    /// The selected physical declaration file. An absent branch requires closed negative lookups.
    #[serde(
        default,
        deserialize_with = "super::optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub target: Option<String>,
}

/// Physical ambient Function reached through the selected wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAmbientFunction {
    /// Virtual absolute path to the physical declaration file.
    pub path: String,
    /// Complete exported declaration.
    pub declaration: TypeScriptProgramRange,
    /// The Function's own identifier.
    pub name: TypeScriptProgramRange,
}
