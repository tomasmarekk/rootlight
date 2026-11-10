//! Exact written Jsonnet roles never inherit JSON, JavaScript or object runtime
//! binding authority. The native producer owns dialect and lexical certificates.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "jsonnet.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "jsonnet.function.declaration") => Some(EntityKind::Function),
        (SyntaxFactKind::Declaration, "jsonnet.parameter.declaration") => {
            Some(EntityKind::Parameter)
        }
        (SyntaxFactKind::Declaration, "jsonnet.variable.declaration") => Some(EntityKind::Variable),
        (SyntaxFactKind::Declaration, "jsonnet.field.declaration") => Some(EntityKind::Field),
        _ => None,
    }
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    (text.len() <= maximum.min(256)
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && !matches!(
            text,
            "assert"
                | "else"
                | "error"
                | "false"
                | "for"
                | "function"
                | "if"
                | "import"
                | "importstr"
                | "importbin"
                | "in"
                | "local"
                | "null"
                | "tailstrict"
                | "then"
                | "self"
                | "super"
                | "true"
        ))
    .then_some(text)
}

pub(super) fn captured_name_for_fact<'a>(
    fact: &SyntaxFact,
    text: &'a str,
    maximum: usize,
) -> Option<&'a str> {
    (fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "jsonnet.name.definition" | "jsonnet.module.reference" | "jsonnet.local.reference"
        ))
    .then(|| captured_name(text, maximum))
    .flatten()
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
    fn dedicated_written_roles_require_exact_namespace_and_kind() {
        for (label, kind) in [
            ("jsonnet.function.declaration", EntityKind::Function),
            ("jsonnet.parameter.declaration", EntityKind::Parameter),
            ("jsonnet.variable.declaration", EntityKind::Variable),
            ("jsonnet.field.declaration", EntityKind::Field),
        ] {
            assert_eq!(
                entity_kind(&fact(SyntaxFactKind::Declaration, label)),
                Some(kind)
            );
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Occurrence, label)), None);
        }
        for label in [
            "json.function.declaration",
            "javascript.function.declaration",
            "jsonnet.function.declaration.extra",
            "jsonnet.import.declaration",
        ] {
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Declaration, label)), None);
        }
    }

    #[test]
    fn written_names_preserve_case_and_exact_source_byte_limits() {
        for text in ["BASE", "choose", "join_objects", "_private", "value2"] {
            assert_eq!(captured_name(text, text.len()), Some(text));
            assert_eq!(captured_name(text, text.len() - 1), None);
        }
        for text in [
            "",
            "local",
            "self",
            "super",
            "a.b",
            "'quoted'",
            "[computed]",
            "first,second",
            "λ",
        ] {
            assert_eq!(captured_name(text, usize::MAX), None);
        }
    }

    #[test]
    fn reference_names_never_accept_foreign_fact_roles_or_call_authority() {
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "jsonnet.local.reference"),
                "value",
                5
            ),
            Some("value")
        );
        for (kind, label) in [
            (SyntaxFactKind::Declaration, "jsonnet.local.reference"),
            (SyntaxFactKind::Occurrence, "jsonnet.call.reference"),
            (SyntaxFactKind::Occurrence, "jsonnet.import.reference"),
            (SyntaxFactKind::Occurrence, "json.identifier.reference"),
        ] {
            assert_eq!(captured_name_for_fact(&fact(kind, label), "value", 5), None);
        }
    }
}
