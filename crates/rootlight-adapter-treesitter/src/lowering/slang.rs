//! Lower only exact written Slang outline labels from its native source proof.
//! Backend certificates never establish shader evaluation, References or Calls.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain};

pub(super) fn written_identity(kind: EntityKind, label: &str) -> bool {
    kind == EntityKind::Function && label == "slang.function.declaration"
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let detail = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Root, "slang.file.root")
        | (
            SyntaxFactKind::Module,
            "slang.native_slang.file.module" | "slang.native_glsl.file.module",
        ) => Some(
            "slang-shader-environment-preprocessing-linking-imports-types-bindings-and-calls-unavailable",
        ),
        (
            SyntaxFactKind::Signature,
            "slang.native_context_unavailable.signature"
            | "slang.native_context_unavailable.expression",
        ) => Some("slang-whole-clean-source-backend-or-supported-owner-unavailable"),
        (
            SyntaxFactKind::Signature,
            "slang.environment_unavailable.expression" | "slang.body_unavailable.expression",
        ) => Some("slang-source-context-does-not-qualify-environment-bindings-or-calls"),
        (
            SyntaxFactKind::Signature,
            "slang.native_slang.root_context.signature"
            | "slang.native_glsl.root_context.signature"
            | "slang.native_slang.function_context.signature"
            | "slang.native_glsl.function_context.signature",
        ) => Some("slang-native-source-certificate-is-not-a-semantic-signature"),
        _ => None,
    };
    [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ]
    .into_iter()
    .filter_map(move |domain| detail.map(|detail| (domain, detail)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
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
    fn native_backend_labels_keep_every_semantic_domain_explicitly_incomplete() {
        assert_eq!(
            gaps(&fact(
                SyntaxFactKind::Module,
                "slang.native_glsl.file.module"
            ))
            .count(),
            3
        );
        assert_eq!(
            gaps(&fact(SyntaxFactKind::Root, "slang.file.root")).count(),
            3
        );
        for label in [
            "slang.native_context_unavailable.signature",
            "slang.native_context_unavailable.expression",
        ] {
            let refusal = fact(SyntaxFactKind::Signature, label);
            assert_eq!(
                gaps(&refusal).collect::<Vec<_>>(),
                vec![
                    (
                        FactDomain::Entities,
                        "slang-whole-clean-source-backend-or-supported-owner-unavailable"
                    ),
                    (
                        FactDomain::Occurrences,
                        "slang-whole-clean-source-backend-or-supported-owner-unavailable"
                    ),
                    (
                        FactDomain::Relations,
                        "slang-whole-clean-source-backend-or-supported-owner-unavailable"
                    ),
                ]
            );
        }
        assert!(written_identity(
            EntityKind::Function,
            "slang.function.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Function,
            "glsl.function.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Variable,
            "slang.function.declaration"
        ));
    }
}
