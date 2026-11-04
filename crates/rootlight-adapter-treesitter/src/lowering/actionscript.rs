//! Written ActionScript identities retain native owners and physical evidence.
//! Imports, types, values, dispatch and general executable semantics remain open.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain};

pub(super) fn written(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::Namespace, "actionscript.namespace.declaration")
            | (EntityKind::Class, "actionscript.class.declaration")
            | (EntityKind::Interface, "actionscript.interface.declaration")
            | (EntityKind::Function, "actionscript.function.declaration")
            | (EntityKind::Method, "actionscript.method.declaration")
            | (
                EntityKind::Constructor,
                "actionscript.constructor.declaration"
            )
    )
}

pub(super) fn written_scope(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Scope
        && matches!(
            fact.syntax_kind().as_str(),
            "actionscript.namespace.scope"
                | "actionscript.class.scope"
                | "actionscript.interface.scope"
                | "actionscript.function.scope"
                | "actionscript.method.scope"
                | "actionscript.constructor.scope"
        )
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let rows: &[(FactDomain, &'static str)] = match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "actionscript.file.module") => &[
            (
                FactDomain::Entities,
                "actionscript-fields-parameters-and-general-declarations-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "actionscript-general-expression-type-and-use-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-project-import-type-value-and-call-bindings-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.invalid_file.signature") => &[
            (
                FactDomain::Entities,
                "actionscript-complete-native-structure-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "actionscript-complete-native-definition-context-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-complete-native-owner-context-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.unmodeled_structure.signature") => &[
            (
                FactDomain::Entities,
                "actionscript-native-declaration-identity-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "actionscript-native-written-definition-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-native-declaration-owner-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.unmodeled_binding.signature") => &[
            (
                FactDomain::Entities,
                "actionscript-field-parameter-or-namespace-binding-unavailable",
            ),
            (
                FactDomain::Occurrences,
                "actionscript-field-parameter-or-namespace-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-field-parameter-or-namespace-semantics-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.package_contract.signature") => &[(
            FactDomain::Relations,
            "actionscript-package-and-project-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "actionscript.type_contract.signature") => &[(
            FactDomain::Relations,
            "actionscript-type-contract-and-inheritance-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "actionscript.function_contract.signature") => &[(
            FactDomain::Relations,
            "actionscript-function-contract-and-dispatch-bindings-unavailable",
        )],
        (SyntaxFactKind::Signature, "actionscript.import.signature") => &[
            (
                FactDomain::Occurrences,
                "actionscript-import-occurrence-binding-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-import-and-project-binding-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.annotation.signature") => &[
            (
                FactDomain::Occurrences,
                "actionscript-annotation-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-annotation-semantics-unavailable",
            ),
        ],
        (SyntaxFactKind::Signature, "actionscript.body_semantics.signature") => &[
            (
                FactDomain::Occurrences,
                "actionscript-executable-use-occurrences-unavailable",
            ),
            (
                FactDomain::Relations,
                "actionscript-executable-binding-and-call-analysis-unavailable",
            ),
        ],
        _ => &[],
    };
    rows.iter().copied()
}
