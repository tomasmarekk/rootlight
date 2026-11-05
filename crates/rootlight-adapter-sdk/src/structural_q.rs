//! Q identities retain simple written names certified by native variable captures.
//! Name acceptance does not establish a declaration, formal binding or value read;
//! native context and lowering own those separate proofs.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

/// Maps exact native fact roles without inferring declarations from written names.
pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "q.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "q.function.declaration") => Some(EntityKind::Function),
        (SyntaxFactKind::Declaration, "q.parameter.declaration") => Some(EntityKind::Parameter),
        _ => None,
    }
}

/// Borrows a bounded simple name without interpreting Q namespace or keyword context.
///
/// The native caller must certify a complete variable with one same-range
/// identifier element; `_init_identifier` alone does not prove its syntax role.
pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    (text.len() <= maximum
        && first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'))
    .then_some(text)
}

/// Borrows an exact Q occurrence name while leaving binding proof to the caller.
pub(super) fn captured_name_for_fact<'a>(
    fact: &SyntaxFact,
    text: &'a str,
    maximum: usize,
) -> Option<&'a str> {
    if !matches!(
        (fact.kind(), fact.syntax_kind().as_str()),
        (
            SyntaxFactKind::Occurrence,
            "q.name.definition" | "q.formal.reference"
        )
    ) {
        return None;
    }
    captured_name(text, maximum)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;
    use crate::{
        SyntaxKindLabel, structural_captured_name_for_fact, structural_captured_name_for_language,
        structural_entity_kind, structural_entity_kind_from_source,
    };
    use rootlight_ids::FileId;
    use rootlight_ir::SourceSpan;

    fn fact(kind: SyntaxFactKind, label: &str) -> SyntaxFact {
        SyntaxFact::new(
            1,
            None,
            kind,
            SourceSpan::new(FileId::from_bytes([6; 20]), 0, 1).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn q_entity_kinds_require_exact_native_roles_and_labels() {
        for (role, label, expected) in [
            (SyntaxFactKind::Module, "q.file.module", EntityKind::Module),
            (
                SyntaxFactKind::Declaration,
                "q.function.declaration",
                EntityKind::Function,
            ),
            (
                SyntaxFactKind::Declaration,
                "q.parameter.declaration",
                EntityKind::Parameter,
            ),
        ] {
            let accepted = fact(role, label);
            assert_eq!(entity_kind(&accepted), Some(expected));
            assert_eq!(structural_entity_kind(&accepted), Some(expected));
            assert_eq!(
                structural_entity_kind_from_source(&accepted, "written source"),
                Some(expected)
            );
            for other in [
                SyntaxFactKind::Root,
                SyntaxFactKind::Module,
                SyntaxFactKind::Declaration,
                SyntaxFactKind::Signature,
                SyntaxFactKind::Import,
                SyntaxFactKind::Scope,
                SyntaxFactKind::Occurrence,
                SyntaxFactKind::Comment,
                SyntaxFactKind::StringLiteral,
                SyntaxFactKind::EmbeddedRegion,
                SyntaxFactKind::ErrorRecovery,
            ] {
                if other != role {
                    assert_eq!(structural_entity_kind(&fact(other, label)), None);
                }
            }
        }
    }

    #[test]
    fn q_unknown_entity_labels_do_not_use_substring_classification() {
        for label in [
            "q.namespace.declaration",
            "q.variable.declaration",
            "q.implicit_parameter.declaration",
            "q.unknown.function.declaration",
            "q.function.declaration.extra",
            "q.function.reference",
            "q.formal.reference",
            "q.name.definition",
        ] {
            let rejected = fact(SyntaxFactKind::Declaration, label);
            assert_eq!(entity_kind(&rejected), None, "{label}");
            assert_eq!(structural_entity_kind(&rejected), None, "{label}");
        }
        for label in [
            "qsharp.function.declaration",
            "hack.function.declaration",
            "unknown.function.declaration",
        ] {
            assert_eq!(
                entity_kind(&fact(SyntaxFactKind::Declaration, label)),
                None,
                "{label}"
            );
        }
    }

    #[test]
    fn q_simple_names_preserve_written_case_and_exact_byte_limits() {
        for name in ["symcount", "tab", "col", "Date", "value_2", "x", "y", "z"] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
            assert_eq!(captured_name(name, 0), None);
            assert_eq!(
                structural_captured_name_for_language("q", name, name.len()),
                Some(Cow::Borrowed(name))
            );
        }
        assert_eq!(captured_name("", 0), None);
        assert_eq!(captured_name("", usize::MAX), None);
    }

    #[test]
    fn q_non_simple_names_never_acquire_lexical_identity() {
        for name in [
            "_",
            "_value",
            "2value",
            ".dqe",
            ".dqe.symcount",
            "owner.symcount",
            "`symcount",
            "`",
            "\\d",
            "symcount:",
            "[tab;col]",
            "tab;col",
            "tab[col]",
            "symcount[]",
            "tab col",
            " col",
            "col ",
            "col\n",
            "col\0",
            "λ",
            "colé",
        ] {
            assert_eq!(captured_name(name, usize::MAX), None, "{name:?}");
            assert_eq!(
                structural_captured_name_for_language("q", name, usize::MAX),
                None,
                "{name:?}"
            );
        }
    }

    #[test]
    fn q_definition_and_formal_reference_names_require_occurrences() {
        for label in ["q.name.definition", "q.formal.reference"] {
            let accepted = fact(SyntaxFactKind::Occurrence, label);
            assert_eq!(captured_name_for_fact(&accepted, "col", 3), Some("col"));
            assert_eq!(captured_name_for_fact(&accepted, "col", 2), None);
            assert_eq!(
                structural_captured_name_for_fact("q", &accepted, "col", 3),
                Some(Cow::Borrowed("col"))
            );
            for other in [
                SyntaxFactKind::Root,
                SyntaxFactKind::Module,
                SyntaxFactKind::Declaration,
                SyntaxFactKind::Signature,
                SyntaxFactKind::Import,
                SyntaxFactKind::Scope,
                SyntaxFactKind::Comment,
                SyntaxFactKind::StringLiteral,
                SyntaxFactKind::EmbeddedRegion,
                SyntaxFactKind::ErrorRecovery,
            ] {
                assert_eq!(
                    structural_captured_name_for_fact("q", &fact(other, label), "col", 3),
                    None,
                    "{other:?}: {label}"
                );
            }
        }
    }

    #[test]
    fn q_name_namespace_rejects_unknown_roles_labels_and_foreign_languages() {
        for label in [
            "q.file.module",
            "q.function.declaration",
            "q.parameter.declaration",
            "q.formal_binding_context.signature",
            "q.name.reference",
            "q.name.definition.extra",
            "q.implicit_parameter.definition",
            "q.symbol.definition",
            "q.system_command.definition",
            "qsharp.name.definition",
            "hack.name.definition",
        ] {
            let rejected = fact(SyntaxFactKind::Occurrence, label);
            assert_eq!(
                structural_captured_name_for_fact("q", &rejected, "col", 3),
                None,
                "{label}"
            );
        }
        for language in ["Q", "k", "qsharp", "hack", "python", "unknown"] {
            for label in ["q.name.definition", "q.formal.reference"] {
                assert_eq!(
                    structural_captured_name_for_fact(
                        language,
                        &fact(SyntaxFactKind::Occurrence, label),
                        "col",
                        3,
                    ),
                    None,
                    "{language}: {label}"
                );
            }
        }
    }
}
