//! Exact written Svelte markup labels carry no template binding authority.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "svelte.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "svelte.element.declaration") => {
            Some(EntityKind::MarkupElement)
        }
        (SyntaxFactKind::Declaration, "svelte.attribute.declaration") => {
            Some(EntityKind::MarkupAttribute)
        }
        _ => None,
    }
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    (text.len() <= maximum
        && (first.is_ascii_alphabetic() || matches!(*first, b'_' | b':'))
        && rest
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_-:.|".contains(c)))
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
            "svelte.tag_name.definition" | "svelte.attribute_name.definition"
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
    fn markup_names_preserve_written_case_and_require_exact_roles() {
        for name in [
            "Panel",
            "svelte:component",
            "on:click|once",
            "aria-label",
            "UI.Card",
        ] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
        }
        for name in ["", "{title}", "...props", "a b", "{...props}", "2name", "λ"] {
            assert_eq!(captured_name(name, usize::MAX), None);
        }
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Declaration,
                "svelte.element.declaration"
            )),
            Some(EntityKind::MarkupElement)
        );
        for label in [
            "html.element.declaration",
            "svelte.component.declaration",
            "svelte.element.declaration.extra",
        ] {
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Declaration, label)), None);
        }
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "svelte.tag_name.definition"),
                "Panel",
                5
            ),
            Some("Panel")
        );
        for (kind, label) in [
            (SyntaxFactKind::Declaration, "svelte.tag_name.definition"),
            (SyntaxFactKind::Occurrence, "svelte.tag_name.reference"),
            (
                SyntaxFactKind::Occurrence,
                "javascript.identifier.reference",
            ),
        ] {
            assert_eq!(captured_name_for_fact(&fact(kind, label), "Panel", 5), None);
        }
    }
}
