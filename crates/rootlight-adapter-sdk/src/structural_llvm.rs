//! Exact LLVM global-name captures remain separate from SSA values and host names.
//! These parser-independent labels classify written evidence, never native proof.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

/// Classifies only reviewed LLVM file and written-function declaration labels.
pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "llvm.file.module") => Some(EntityKind::Module),
        (
            SyntaxFactKind::Declaration,
            "llvm.function.declaration" | "llvm.external_function.declaration",
        ) => Some(EntityKind::Function),
        _ => None,
    }
}

/// Retains one bounded literal global identifier without decoding LLVM escapes.
pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    if text.len() > maximum || !text.starts_with('@') {
        return None;
    }
    let body = text.as_bytes().get(1..)?;
    let first = *body.first()?;
    if first == b'"' {
        let interior = body.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        let mut cursor = 0usize;
        while let Some(byte) = interior.get(cursor).copied() {
            if byte.is_ascii_control() || byte == b'"' {
                return None;
            }
            if byte == b'\\' {
                let escaped = interior.get(cursor.checked_add(1)?..cursor.checked_add(3)?)?;
                if !escaped.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                cursor = cursor.checked_add(3)?;
            } else {
                cursor = cursor.checked_add(1)?;
            }
        }
        return Some(text);
    }
    let named_start = first.is_ascii_alphabetic() || matches!(first, b'-' | b'$' | b'.' | b'_');
    let named = named_start
        && body
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'$' | b'.' | b'_'));
    (named || body.iter().all(u8::is_ascii_digit)).then_some(text)
}

/// Admits exact LLVM occurrence labels; foreign roles never gain a name fallback.
pub(super) fn captured_name_for_fact<'a>(
    fact: &SyntaxFact,
    text: &'a str,
    maximum: usize,
) -> Option<&'a str> {
    if fact.kind() != SyntaxFactKind::Occurrence
        || !matches!(
            fact.syntax_kind().as_str(),
            "llvm.name.definition" | "llvm.declared_name.definition"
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
    fn literal_global_names_keep_sigils_quotes_case_and_exact_limits() {
        for name in [
            "@entry",
            "@Julia.gc_alloc",
            "@0",
            "@\"written name\"",
            "@\"x\\20y\"",
        ] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
        }
        for name in [
            "",
            "@",
            "%0",
            "entry",
            " @entry",
            "@entry ",
            "@a/b",
            "@\"x\\yy\"",
            "@\"x\n\"",
        ] {
            assert_eq!(captured_name(name, usize::MAX), None, "{name:?}");
        }
    }

    #[test]
    fn exact_namespace_and_role_do_not_classify_ssa_or_semantic_targets() {
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Declaration,
                "llvm.external_function.declaration"
            )),
            Some(EntityKind::Function)
        );
        for label in [
            "llvm.variable.declaration",
            "llvm.function.declaration.extra",
            "assembly.function.declaration",
            "llvm.call.declaration",
        ] {
            assert_eq!(entity_kind(&fact(SyntaxFactKind::Declaration, label)), None);
        }
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Declaration, "llvm.name.definition"),
                "@entry",
                6
            ),
            None
        );
        assert_eq!(
            captured_name_for_fact(
                &fact(SyntaxFactKind::Occurrence, "llvm.ssa.reference"),
                "@entry",
                6
            ),
            None
        );
        let name = fact(SyntaxFactKind::Occurrence, "llvm.name.definition");
        assert!(
            super::super::structural_captured_name_for_fact("llvm", &name, "@\"written name\"", 64)
                .is_some()
        );
        assert!(
            super::super::structural_captured_name_for_fact("c", &name, "@entry", 64).is_none()
        );
    }
}
