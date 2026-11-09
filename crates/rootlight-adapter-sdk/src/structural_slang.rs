//! Dedicated Slang labels classify written outline evidence, never shader targets.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (
            SyntaxFactKind::Module,
            "slang.native_slang.file.module" | "slang.native_glsl.file.module",
        ) => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "slang.function.declaration") => Some(EntityKind::Function),
        _ => None,
    }
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    (text.len() <= maximum.min(256)
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'))
    .then_some(text)
}

pub(super) fn captured_name_for_fact<'source>(
    fact: &SyntaxFact,
    text: &'source str,
    maximum: usize,
) -> Option<&'source str> {
    (fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str() == "slang.name.definition")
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
    fn labels_keep_slang_separate_from_its_native_backend_and_host_semantics() {
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Declaration,
                "slang.function.declaration"
            )),
            Some(EntityKind::Function)
        );
        for label in [
            "glsl.function.declaration",
            "hlsl.function.declaration",
            "slang.shader.declaration",
            "slang.function.declaration.extra",
        ] {
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Declaration, label)), None);
        }
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Occurrence,
                "slang.function.declaration"
            )),
            None
        );
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "slang.name.definition"),
                "computeMain",
                11
            ),
            Some("computeMain")
        );
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "slang.target.reference"),
                "computeMain",
                11
            ),
            None
        );
    }

    #[test]
    fn bounded_plain_names_preserve_spelling_without_qualified_or_attribute_forms() {
        for name in ["main", "computeMain", "_private", "value2", "SV_POSITION"] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
        }
        for name in ["", "A::main", "main()", "[shader]", "2name", "name "] {
            assert_eq!(captured_name(name, 256), None);
        }
    }
}
