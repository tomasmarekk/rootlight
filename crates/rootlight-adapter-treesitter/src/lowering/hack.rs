//! Written Hack declarations retain exact language-owned names and containment.
//! Parameters, imports, type/value binding and runtime dispatch remain explicit gaps.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain};

pub(super) fn written(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::Namespace, "hack.namespace.declaration")
            | (EntityKind::Class, "hack.class.declaration")
            | (EntityKind::Interface, "hack.interface.declaration")
            | (EntityKind::Function, "hack.function.declaration")
            | (EntityKind::Method, "hack.method.declaration")
            | (EntityKind::Constructor, "hack.constructor.declaration")
    )
}

pub(super) fn written_scope(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Scope
        && matches!(
            fact.syntax_kind().as_str(),
            "hack.namespace.scope"
                | "hack.class.scope"
                | "hack.interface.scope"
                | "hack.function.scope"
                | "hack.method.scope"
                | "hack.constructor.scope"
        )
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let rows: &[(FactDomain, &'static str)] = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "hack.file.module") => &[
            (
                FactDomain::Entities,
                "hack-fields-parameters-traits-enums-and-type-aliases-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "hack-general-expression-type-and-use-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-project-import-type-value-and-call-bindings-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.invalid_file.signature") => &[
            (
                FactDomain::Entities,
                "hack-complete-native-structure-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "hack-complete-native-definition-context-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-complete-native-owner-context-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.unmodeled_structure.signature") => &[
            (
                FactDomain::Entities,
                "hack-native-declaration-identity-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "hack-native-written-definition-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-native-declaration-owner-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.unmodeled_binding.signature") => &[
            (
                FactDomain::Entities,
                "hack-field-formal-type-or-xhp-attribute-identity-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "hack-field-formal-type-or-xhp-attribute-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-field-formal-type-or-xhp-attribute-semantics-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.namespace_contract.signature") => &[(
            FactDomain::Relations,
            "hack-namespace-import-and-project-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "hack.type_contract.signature") => &[(
            FactDomain::Relations,
            "hack-type-inheritance-interface-and-xhp-contract-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "hack.function_contract.signature") => &[(
            FactDomain::Relations,
            "hack-function-contract-and-dispatch-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "hack.import.signature") => &[
            (
                FactDomain::Occurrences,
                "hack-import-and-trait-use-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-import-trait-and-project-bindings-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.attribute.signature") => &[
            (
                FactDomain::Occurrences,
                "hack-attribute-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-attribute-semantics-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "hack.body_semantics.signature") => &[
            (
                FactDomain::Occurrences,
                "hack-executable-use-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "hack-executable-binding-and-call-analysis-unavailable",
            ),
        ],
        _ => &[],
    };
    rows.iter().copied()
}
