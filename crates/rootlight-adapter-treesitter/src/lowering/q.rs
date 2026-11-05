//! Q facts preserve named lambdas, explicit formals and native value-use proof.
//! Runtime namespaces, evaluation and callee identity remain separate gaps.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain, OccurrenceRole};

pub(super) fn written_identity(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::Function, "q.function.declaration")
            | (EntityKind::Parameter, "q.parameter.declaration")
    )
}

pub(super) fn signature(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature && fact.syntax_kind().as_str() == "q.header.signature"
}

pub(super) fn occurrence_role(fact: &SyntaxFact) -> Option<OccurrenceRole> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Occurrence, "q.formal.reference") => Some(OccurrenceRole::Read),
        (SyntaxFactKind::Comment, "q.comment.comment") => Some(OccurrenceRole::Documentation),
        (SyntaxFactKind::StringLiteral, "q.string.string") => Some(OccurrenceRole::StringEvidence),
        _ => None,
    }
}

pub(super) fn source_gap(fact: &SyntaxFact) -> Option<&'static str> {
    (fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str() == "q.formal.reference")
        .then_some("q-native-value-use-or-same-owner-formal-binding-unavailable")
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let reason = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Root, "q.file.root") => Some(
            "q-written-named-lambdas-explicit-formals-and-certified-value-reads-only-runtime-namespace-evaluation-and-callee-bindings-unavailable",
        ),
        (
            SyntaxFactKind::Signature,
            "q.invalid_file.signature"
            | "q.formal_binding_unavailable.signature"
            | "q.unmodeled_formals.signature"
            | "q.application_arguments.signature"
            | "q.unmodeled_name.expression"
            | "q.body_semantics.expression"
            | "q.sql_semantics.expression"
            | "q.system_command.expression"
            | "q.anonymous_callable.signature"
            | "q.invalid_atom.expression",
        ) => Some("q-retained-native-construct-without-structural-or-binding-proof"),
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
    fn q_read_role_requires_the_exact_native_certificate_label() {
        assert_eq!(
            occurrence_role(&fact(SyntaxFactKind::Occurrence, "q.formal.reference")),
            Some(OccurrenceRole::Read)
        );
        for (kind, label) in [
            (SyntaxFactKind::Signature, "q.formal.reference"),
            (SyntaxFactKind::Occurrence, "q.unmodeled_name.reference"),
            (SyntaxFactKind::Occurrence, "q.formal_argument.reference"),
            (SyntaxFactKind::Occurrence, "qsharp.formal.reference"),
        ] {
            assert_eq!(occurrence_role(&fact(kind, label)), None);
        }
    }

    #[test]
    fn q_identity_uses_only_written_headers_and_exact_declaration_kinds() {
        assert!(written_identity(
            EntityKind::Function,
            "q.function.declaration"
        ));
        assert!(written_identity(
            EntityKind::Parameter,
            "q.parameter.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Function,
            "q.parameter.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Namespace,
            "q.namespace.declaration"
        ));
        assert!(signature(&fact(
            SyntaxFactKind::Signature,
            "q.header.signature"
        )));
        assert!(!signature(&fact(
            SyntaxFactKind::Signature,
            "q.formal_binding_context.signature"
        )));
    }

    #[test]
    fn q_root_and_unsupported_native_shapes_retain_all_fact_domain_gaps() {
        assert_eq!(gaps(&fact(SyntaxFactKind::Root, "q.file.root")).count(), 3);
        assert_eq!(
            gaps(&fact(
                SyntaxFactKind::Signature,
                "q.system_command.expression"
            ))
            .count(),
            3
        );
        assert_eq!(
            gaps(&fact(SyntaxFactKind::Signature, "q.header.signature")).count(),
            0
        );
        assert!(source_gap(&fact(SyntaxFactKind::Occurrence, "q.formal.reference")).is_some());
    }
}
