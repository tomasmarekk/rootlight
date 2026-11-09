//! Exact Starlark structural labels stay separate from Python and host rules.
//! Native extraction owns binder proof; names alone provide no lexical authority.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "starlark.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "starlark.function.declaration") => {
            Some(EntityKind::Function)
        }
        (SyntaxFactKind::Declaration, "starlark.parameter.declaration") => {
            Some(EntityKind::Parameter)
        }
        (SyntaxFactKind::Declaration, "starlark.variable.declaration") => {
            Some(EntityKind::Variable)
        }
        _ => None,
    }
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    (text.len() <= maximum.min(256)
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
    .then_some(text)
}

pub(super) fn captured_name_for_fact<'a>(
    fact: &SyntaxFact,
    text: &'a str,
    maximum: usize,
) -> Option<&'a str> {
    if fact.kind() != SyntaxFactKind::Occurrence
        || !matches!(
            fact.syntax_kind().as_str(),
            "starlark.name.definition" | "starlark.module.reference" | "starlark.local.reference"
        )
    {
        return None;
    }
    captured_name(text, maximum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyntaxKindLabel;
    use rootlight_ids::FileId;
    use rootlight_ir::SourceSpan;

    fn fact(kind: SyntaxFactKind, label: &str) -> SyntaxFact {
        SyntaxFact::new(
            1,
            None,
            kind,
            SourceSpan::new(FileId::from_bytes([4; 20]), 0, 1).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn starlark_identity_requires_its_exact_namespace_and_fact_role() {
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Declaration,
                "starlark.variable.declaration"
            )),
            Some(EntityKind::Variable)
        );
        for label in [
            "python.module_variable.declaration",
            "starlark.variable.declaration.extra",
            "starlark.function.reference",
            "starlark.rule.declaration",
        ] {
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Declaration, label)), None);
        }
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Occurrence,
                "starlark.variable.declaration"
            )),
            None
        );
    }

    #[test]
    fn simple_written_names_preserve_case_and_exact_byte_limits() {
        for name in [
            "DOCKER_REGISTRY_URL",
            "PROMETHEUS_JAVA_VERSION",
            "_private",
            "arg2",
        ] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
        }
        for name in ["", "a.b", "@repo//:defs.bzl", "name ", "2name", "value()"] {
            assert_eq!(captured_name(name, usize::MAX), None);
        }
    }

    #[test]
    fn name_labels_do_not_confer_reference_authority_on_foreign_roles() {
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "starlark.module.reference"),
                "value",
                5
            ),
            Some("value")
        );
        for (kind, label) in [
            (SyntaxFactKind::Declaration, "starlark.module.reference"),
            (SyntaxFactKind::Occurrence, "python.module_read.reference"),
            (SyntaxFactKind::Occurrence, "starlark.call.reference"),
            (
                SyntaxFactKind::Occurrence,
                "starlark.lexical.reference.extra",
            ),
        ] {
            assert_eq!(captured_name_for_fact(&fact(kind, label), "value", 5), None);
        }
    }
}
