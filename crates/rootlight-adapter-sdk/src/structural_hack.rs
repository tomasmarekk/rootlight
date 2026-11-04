//! Hack identities require exact native labels and written namespace/XHP names.
//! Source spelling remains independent of runtime name mangling or type binding.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "hack.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "hack.namespace.declaration") => Some(EntityKind::Namespace),
        (SyntaxFactKind::Declaration, "hack.class.declaration") => Some(EntityKind::Class),
        (SyntaxFactKind::Declaration, "hack.interface.declaration") => Some(EntityKind::Interface),
        (SyntaxFactKind::Declaration, "hack.function.declaration") => Some(EntityKind::Function),
        (SyntaxFactKind::Declaration, "hack.method.declaration") => Some(EntityKind::Method),
        (SyntaxFactKind::Declaration, "hack.constructor.declaration") => {
            Some(EntityKind::Constructor)
        }
        _ => None,
    }
}

fn identifier_chars(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn identifier(text: &str) -> bool {
    identifier_chars(text)
        // Native keyword spellings preserve case. Folding would reject the
        // original namespace component XHP as the distinct modifier xhp.
        && ![
            "namespace",
            "class",
            "function",
            "interface",
            "trait",
            "newtype",
            "type",
            "enum",
            "new",
            "return",
            "foreach",
            "if",
            "else",
            "while",
            "switch",
            "case",
            "default",
            "break",
            "continue",
            "throw",
            "try",
            "catch",
            "finally",
            "extends",
            "implements",
            "use",
            "as",
            "is",
            "inout",
            "await",
            "async",
            "public",
            "private",
            "protected",
            "abstract",
            "final",
            "static",
            "const",
            "xhp",
        ]
        .contains(&text)
}

fn namespace(text: &str) -> bool {
    !text.is_empty() && text.split('\\').all(identifier_chars)
}

fn declaration_name(text: &str) -> bool {
    if identifier(text) {
        return true;
    }
    let xhp = text.strip_prefix(':').unwrap_or(text);
    (text.starts_with(':') || xhp.contains([':', '-']))
        && xhp.split([':', '-']).all(identifier_chars)
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    (text.len() <= maximum && (declaration_name(text) || (text.contains('\\') && namespace(text))))
        .then_some(text)
}

pub(super) fn captured_name_for_fact<'a>(
    fact: &SyntaxFact,
    text: &'a str,
    maximum: usize,
) -> Option<&'a str> {
    if fact.kind() != SyntaxFactKind::Occurrence || text.len() > maximum {
        return None;
    }
    match fact.syntax_kind().as_str() {
        "hack.name.definition" if declaration_name(text) => Some(text),
        "hack.namespace_name.definition" if namespace(text) => Some(text),
        _ => None,
    }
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
            SourceSpan::new(FileId::from_bytes([2; 20]), 0, 1).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn exact_hack_labels_do_not_admit_substring_or_foreign_identity() {
        assert_eq!(
            entity_kind(&fact(SyntaxFactKind::Declaration, "hack.class.declaration")),
            Some(EntityKind::Class)
        );
        for label in [
            "hack.unknown_class.declaration",
            "hack.parameter.declaration",
            "hack.class.reference",
            "php.class.declaration",
        ] {
            assert_eq!(
                entity_kind(&fact(SyntaxFactKind::Declaration, label)),
                None,
                "{label}"
            );
        }
    }

    #[test]
    fn written_names_preserve_namespace_and_xhp_spelling_without_mangling() {
        let ordinary = fact(SyntaxFactKind::Occurrence, "hack.name.definition");
        let namespace = fact(SyntaxFactKind::Occurrence, "hack.namespace_name.definition");
        for name in [
            "node",
            "__construct",
            ":ui:button",
            ":ui:button-row",
            "ui:button",
        ] {
            assert_eq!(captured_name_for_fact(&ordinary, name, 128), Some(name));
        }
        assert_eq!(
            captured_name_for_fact(&namespace, "Facebook\\XHP\\Core", 128),
            Some("Facebook\\XHP\\Core")
        );
        assert_eq!(
            captured_name_for_fact(&ordinary, "Facebook\\XHP\\Core", 128),
            None
        );
        for name in [
            "",
            "class",
            "foo()",
            "$value",
            "::owner",
            ":ui::button",
            "\\Written",
            "A\\\\B",
            "A\\",
            "foo bar",
            "écrit",
        ] {
            assert_eq!(captured_name(name, 128), None, "{name}");
        }
        assert_eq!(captured_name("Written", 6), None);
    }

    #[test]
    fn native_name_context_separates_keywords_from_qualified_namespace_and_xhp_parts() {
        let ordinary = fact(SyntaxFactKind::Occurrence, "hack.name.definition");
        let namespace = fact(SyntaxFactKind::Occurrence, "hack.namespace_name.definition");
        for name in [
            "UPPER_CASE",
            "READ",
            "XHP",
            ":ui:class",
            ":function:button-row",
        ] {
            assert_eq!(
                captured_name_for_fact(&ordinary, name, 128),
                Some(name),
                "{name}"
            );
        }
        for name in ["UPPER\\class", "Written\\function", "Facebook\\XHP\\Core"] {
            assert_eq!(
                captured_name_for_fact(&namespace, name, 128),
                Some(name),
                "{name}"
            );
            assert_eq!(captured_name_for_fact(&ordinary, name, 128), None, "{name}");
        }
        for name in ["class", "function", "namespace", "xhp"] {
            assert_eq!(captured_name_for_fact(&ordinary, name, 128), None, "{name}");
            assert_eq!(captured_name(name, 128), None, "{name}");
        }
    }
}
