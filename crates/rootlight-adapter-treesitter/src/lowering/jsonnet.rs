//! Jsonnet source-written identities and ordered lexical reads stay independent
//! of import evaluation, lazy object dispatch, recursive bindings and Calls.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain, OccurrenceRole};

pub(super) fn written_identity(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::Function, "jsonnet.function.declaration")
            | (EntityKind::Parameter, "jsonnet.parameter.declaration")
            | (EntityKind::Variable, "jsonnet.variable.declaration")
            | (EntityKind::Field, "jsonnet.field.declaration")
    )
}

pub(super) fn signature(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "jsonnet.header.signature"
}

pub(super) fn required(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "jsonnet.module.reference" | "jsonnet.local.reference"
        )
}

pub(super) fn occurrence_role(fact: &SyntaxFact) -> Option<OccurrenceRole> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Occurrence, "jsonnet.module.reference" | "jsonnet.local.reference") => {
            Some(OccurrenceRole::Reference)
        }
        (SyntaxFactKind::Comment, "jsonnet.comment.comment") => Some(OccurrenceRole::Documentation),
        (SyntaxFactKind::StringLiteral, "jsonnet.string.string") => {
            Some(OccurrenceRole::StringEvidence)
        }
        _ => None,
    }
}

pub(super) fn source_gap(fact: &SyntaxFact) -> Option<&'static str> {
    required(fact).then_some("jsonnet-native-lexical-reference-target-not-uniquely-materialized")
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let reason = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Root, "jsonnet.file.root") => Some(
            "jsonnet-written-binders-and-ordered-lexical-references-only-imports-lazy-objects-evaluation-and-calls-unproved",
        ),
        (
            SyntaxFactKind::Signature,
            "jsonnet.native_context_unavailable.expression"
            | "jsonnet.context_unavailable.signature",
        ) => Some("jsonnet-complete-native-source-or-supported-lexical-context-unavailable"),
        (
            SyntaxFactKind::Signature,
            "jsonnet.unresolved_name.signature"
            | "jsonnet.unresolved_name.expression"
            | "jsonnet.call_unresolved.expression"
            | "jsonnet.import_unresolved.expression"
            | "jsonnet.lazy_scope_unavailable.expression",
        ) => Some(
            "jsonnet-written-use-does-not-prove-import-lazy-object-evaluation-or-runtime-target",
        ),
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
            SourceSpan::new(FileId::from_bytes([4; 20]), 0, 1).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn exact_native_reference_roles_do_not_imply_reads_or_calls() {
        assert_eq!(
            occurrence_role(&fact(SyntaxFactKind::Occurrence, "jsonnet.local.reference")),
            Some(OccurrenceRole::Reference)
        );
        for label in [
            "jsonnet.call.reference",
            "jsonnet.import.reference",
            "json.identifier.reference",
            "jsonnet.local.reference.extra",
        ] {
            assert_eq!(
                occurrence_role(&fact(SyntaxFactKind::Occurrence, label)),
                None
            );
        }
        for label in [
            "jsonnet.unresolved_name.signature",
            "jsonnet.unresolved_name.expression",
        ] {
            let unresolved = fact(SyntaxFactKind::Signature, label);
            let reason = "jsonnet-written-use-does-not-prove-import-lazy-object-evaluation-or-runtime-target";
            assert_eq!(
                gaps(&unresolved).collect::<Vec<_>>(),
                vec![
                    (FactDomain::Entities, reason),
                    (FactDomain::Occurrences, reason),
                    (FactDomain::Relations, reason),
                ]
            );
            assert_eq!(occurrence_role(&unresolved), None);
            assert!(!required(&unresolved));
            assert!(!signature(&unresolved));
        }
    }

    #[test]
    fn stable_written_header_identity_excludes_full_lexical_context() {
        assert!(signature(&fact(
            SyntaxFactKind::Signature,
            "jsonnet.header.signature"
        )));
        assert!(!signature(&fact(
            SyntaxFactKind::Signature,
            "jsonnet.lexical_context.signature"
        )));
        assert!(written_identity(
            EntityKind::Field,
            "jsonnet.field.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Function,
            "javascript.function.declaration"
        ));
        assert_eq!(
            gaps(&fact(SyntaxFactKind::Root, "jsonnet.file.root")).count(),
            3
        );
    }
}
