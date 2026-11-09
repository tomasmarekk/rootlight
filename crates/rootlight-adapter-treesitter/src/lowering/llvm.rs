//! Lower written LLVM functions without inventing SSA or executable semantics.
//! External declaration sites remain declarations, even when their names resolve.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain, OccurrenceRole};

/// Returns whether an exact declaration uses the LLVM written-source identity.
pub(super) fn written_identity(kind: EntityKind, label: &str) -> bool {
    kind == EntityKind::Function
        && matches!(
            label,
            "llvm.function.declaration" | "llvm.external_function.declaration"
        )
}

/// Separates external declarations from function implementations at their sites.
pub(super) fn declaration_role(fact: &SyntaxFact) -> Option<OccurrenceRole> {
    match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Occurrence, "llvm.declared_name.definition") => {
            Some(OccurrenceRole::Declaration)
        }
        (SyntaxFactKind::Occurrence, "llvm.name.definition") => Some(OccurrenceRole::Definition),
        _ => None,
    }
}

/// Keeps semantic limitations mandatory even when optional query work stops.
pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let detail = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Root, "llvm.file.root") | (SyntaxFactKind::Module, "llvm.file.module") => {
            Some("llvm-ir-ssa-control-flow-calls-types-linkage-attributes-and-metadata-unavailable")
        }
        (SyntaxFactKind::Signature, "llvm.native_context_unavailable.expression") => {
            Some("llvm-complete-native-module-identity-unavailable")
        }
        (SyntaxFactKind::Signature, "llvm.header.signature") => {
            Some("llvm-written-header-does-not-qualify-semantic-signature")
        }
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
    fn external_and_defined_sites_have_different_roles() {
        assert_eq!(
            declaration_role(&fact(
                SyntaxFactKind::Occurrence,
                "llvm.declared_name.definition"
            )),
            Some(OccurrenceRole::Declaration)
        );
        assert_eq!(
            declaration_role(&fact(SyntaxFactKind::Occurrence, "llvm.name.definition")),
            Some(OccurrenceRole::Definition)
        );
        assert_eq!(
            declaration_role(&fact(
                SyntaxFactKind::Declaration,
                "llvm.declared_name.definition"
            )),
            None
        );
    }

    #[test]
    fn mandatory_root_keeps_all_semantic_domains_incomplete() {
        assert_eq!(
            gaps(&fact(SyntaxFactKind::Root, "llvm.file.root")).count(),
            3
        );
        assert!(!written_identity(
            EntityKind::Variable,
            "llvm.function.declaration"
        ));
        assert!(!written_identity(
            EntityKind::Function,
            "c.function.declaration"
        ));
    }
}
