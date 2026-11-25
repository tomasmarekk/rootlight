//! A configured explicit re-export with a physical Interface and its external module augmentations.
use super::{
    TypeScriptProgramAliasedImportDeclarationKind, TypeScriptProgramExplicitInterfaceImport,
    TypeScriptProgramExplicitInterfaceReexport, TypeScriptProgramRange,
};
use serde::{Deserialize, Serialize};

/// Full checker-selected merged declaration set for one written binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAugmentedReexport {
    /// Project source importing the public name.
    pub source: String,
    /// Exact named import in the consumer.
    pub import: TypeScriptProgramExplicitInterfaceImport,
    /// Exact explicit re-export selecting the merged terminal.
    pub barrel: TypeScriptProgramExplicitInterfaceReexport,
    /// Module containing the base Interface.
    pub physical_module: String,
    /// All selected declarations, including their authored augmentation when applicable.
    pub declarations: Vec<TypeScriptProgramAugmentedDeclaration>,
}

/// A physical definition selected by the TypeScript checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAugmentedDeclaration {
    /// Project member containing this declaration.
    pub path: String,
    /// Kind observed by the checker.
    pub kind: TypeScriptProgramAliasedImportDeclarationKind,
    /// Whole declaration, including any export modifier.
    pub declaration: TypeScriptProgramRange,
    /// Own identifier.
    pub name: TypeScriptProgramRange,
    /// The containing external module augmentation for an off-module declaration.
    #[serde(
        default,
        deserialize_with = "super::optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub augmentation: Option<TypeScriptProgramAugmentationOwner>,
}

/// Direct containing external module declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAugmentationOwner {
    /// The complete declare module statement.
    pub statement: TypeScriptProgramRange,
    /// Its written quoted relative specifier.
    pub literal: TypeScriptProgramRange,
}
