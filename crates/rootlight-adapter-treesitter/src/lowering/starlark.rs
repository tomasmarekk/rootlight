//! Lower exact written Starlark identities and certified lexical references.
//! Host validation, imported symbols and macro execution remain explicit gaps.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain, OccurrenceRole};

pub(super) fn written_identity(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::Function, "starlark.function.declaration")
            | (EntityKind::Parameter, "starlark.parameter.declaration")
            | (EntityKind::Variable, "starlark.variable.declaration")
    )
}

pub(super) fn signature(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "starlark.header.signature"
}

pub(super) fn required(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "starlark.module.reference" | "starlark.local.reference"
        )
}

pub(super) fn occurrence_role(fact: &SyntaxFact) -> Option<OccurrenceRole> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        // Original source-authored obligations require Reference, not Read.
        (SyntaxFactKind::Occurrence, "starlark.module.reference" | "starlark.local.reference") => {
            Some(OccurrenceRole::Reference)
        }
        (SyntaxFactKind::Comment, "starlark.comment.comment") => {
            Some(OccurrenceRole::Documentation)
        }
        (SyntaxFactKind::StringLiteral, "starlark.string.string") => {
            Some(OccurrenceRole::StringEvidence)
        }
        _ => None,
    }
}

pub(super) fn source_gap(fact: &SyntaxFact) -> Option<&'static str> {
    required(fact).then_some("starlark-native-lexical-reference-target-not-uniquely-materialized")
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let reason = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Root, "starlark.file.root") => Some(
            "starlark-written-functions-simple-binders-and-lexical-references-only-bazel-host-validation-load-targets-and-macro-call-authority-unproved",
        ),
        (
            SyntaxFactKind::Signature,
            "starlark.native_context_unavailable.expression"
            | "starlark.context_unavailable.signature"
            | "starlark.context_unavailable.expression",
        ) => Some("starlark-full-clean-native-source-or-supported-lexical-context-unavailable"),
        (
            SyntaxFactKind::Signature,
            "starlark.load_unresolved.expression"
            | "starlark.call_unresolved.expression"
            | "starlark.unresolved_name.expression",
        ) => Some("starlark-retained-written-use-does-not-prove-load-rule-macro-or-lexical-target"),
        _ => None,
    };
    reason.into_iter().flat_map(|reason| {
        [
            FactDomain::Entities,
            FactDomain::Occurrences,
            FactDomain::Relations,
        ]
        .into_iter()
        .map(move |domain| (domain, reason))
    })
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
            SourceSpan::new(FileId::from_bytes([5; 20]), 0, 1).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn exact_reference_contract_does_not_create_call_or_read_roles() {
        let reference = fact(SyntaxFactKind::Occurrence, "starlark.module.reference");
        assert!(required(&reference));
        assert_eq!(occurrence_role(&reference), Some(OccurrenceRole::Reference));
        for label in [
            "starlark.call.reference",
            "starlark.load.reference",
            "python.module_read.reference",
            "starlark.lexical.reference.extra",
        ] {
            assert_eq!(
                occurrence_role(&fact(SyntaxFactKind::Occurrence, label)),
                None
            );
        }
    }

    #[test]
    fn body_context_is_not_part_of_written_header_identity() {
        assert!(signature(&fact(
            SyntaxFactKind::Signature,
            "starlark.header.signature"
        )));
        assert!(!signature(&fact(
            SyntaxFactKind::Signature,
            "starlark.lexical_context.signature"
        )));
        assert!(written_identity(
            EntityKind::Variable,
            "starlark.variable.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Function,
            "python.function.declaration"
        ));
        assert_eq!(
            gaps(&fact(SyntaxFactKind::Root, "starlark.file.root")).count(),
            3
        );
    }
}
