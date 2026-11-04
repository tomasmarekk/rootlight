//! ActionScript identities require exact native labels and written names.
//! Package names preserve their dotted source spelling without type resolution.

use crate::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::EntityKind;

pub(super) fn entity_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "actionscript.file.module") => Some(EntityKind::Module),
        (SyntaxFactKind::Declaration, "actionscript.namespace.declaration") => {
            Some(EntityKind::Namespace)
        }
        (SyntaxFactKind::Declaration, "actionscript.class.declaration") => Some(EntityKind::Class),
        (SyntaxFactKind::Declaration, "actionscript.interface.declaration") => {
            Some(EntityKind::Interface)
        }
        (SyntaxFactKind::Declaration, "actionscript.function.declaration") => {
            Some(EntityKind::Function)
        }
        (SyntaxFactKind::Declaration, "actionscript.method.declaration") => {
            Some(EntityKind::Method)
        }
        (SyntaxFactKind::Declaration, "actionscript.constructor.declaration") => {
            Some(EntityKind::Constructor)
        }
        _ => None,
    }
}

pub(super) fn captured_name(text: &str, maximum: usize) -> Option<&str> {
    let mut bytes = text.bytes();
    let first = bytes.next()?;
    (text.len() <= maximum
        && (first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
        && !matches!(
            text,
            "as" | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "extends"
                | "false"
                | "final"
                | "finally"
                | "for"
                | "function"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "internal"
                | "is"
                | "namespace"
                | "native"
                | "new"
                | "null"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "static"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typeof"
                | "use"
                | "var"
                | "void"
                | "while"
                | "with"
        ))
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
        "actionscript.name.definition" => captured_name(text, maximum),
        "actionscript.package_name.definition" => text
            .split('.')
            .all(|part| captured_name(part, maximum).is_some())
            .then_some(text),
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
    fn only_exact_native_actionscript_labels_supply_entity_kinds() {
        for (label, expected) in [
            (
                "actionscript.namespace.declaration",
                Some(EntityKind::Namespace),
            ),
            ("actionscript.class.declaration", Some(EntityKind::Class)),
            (
                "actionscript.interface.declaration",
                Some(EntityKind::Interface),
            ),
            (
                "actionscript.function.declaration",
                Some(EntityKind::Function),
            ),
            ("actionscript.method.declaration", Some(EntityKind::Method)),
            (
                "actionscript.constructor.declaration",
                Some(EntityKind::Constructor),
            ),
            ("actionscript.unknown_class.declaration", None),
            ("javascript.class.declaration", None),
            ("actionscript.name.definition", None),
        ] {
            assert_eq!(
                entity_kind(&fact(SyntaxFactKind::Declaration, label)),
                expected
            );
        }
        assert_eq!(
            entity_kind(&fact(SyntaxFactKind::Module, "actionscript.file.module")),
            Some(EntityKind::Module)
        );
        assert_eq!(
            entity_kind(&fact(
                SyntaxFactKind::Declaration,
                "actionscript.file.module"
            )),
            None
        );
    }

    #[test]
    fn written_names_keep_case_and_package_names_require_their_own_label() {
        for name in ["IHook", "hook", "get", "set", "$written", "_value2"] {
            assert_eq!(captured_name(name, name.len()), Some(name));
            assert_eq!(captured_name(name, name.len() - 1), None);
        }
        for name in [
            "",
            "class",
            "a.b",
            "a()",
            "§generated§",
            "@name",
            "λ",
            " name",
        ] {
            assert_eq!(captured_name(name, 256), None);
        }
        let package = fact(
            SyntaxFactKind::Occurrence,
            "actionscript.package_name.definition",
        );
        assert_eq!(
            captured_name_for_fact(&package, "written.api", 32),
            Some("written.api")
        );
        for name in [
            "",
            ".written",
            "written.",
            "written..api",
            "written .api",
            "written.*",
        ] {
            assert_eq!(captured_name_for_fact(&package, name, 256), None);
        }
        let ordinary = fact(SyntaxFactKind::Occurrence, "actionscript.name.definition");
        assert_eq!(captured_name_for_fact(&ordinary, "written.api", 32), None);
        let foreign = fact(SyntaxFactKind::Occurrence, "haxe.name.definition");
        assert_eq!(captured_name_for_fact(&foreign, "written", 32), None);
    }
}
