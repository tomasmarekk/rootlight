//! Computed object methods retain source identity and their real declaration ancestry.

use super::*;

pub(super) fn declaration(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Declaration
        && fact.syntax_kind().as_str() == "typescript.computed_source_method.declaration"
}

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.computed_method_body.signature"
            | "typescript.computed_method_evaluation.signature"
    )
}

pub(super) fn evidence(
    lowering: &Lowering<'_, '_>,
    declaration: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<Option<rootlight_adapter_sdk::TypeScriptComputedMethodEvidence>, AdapterError> {
    rootlight_adapter_sdk::typescript_computed_method_evidence(
        lowering.coordinates.facts(),
        lowering
            .source_view
            .projected_span(lowering.full_source.span())?,
        declaration,
        cancellation,
    )
}
