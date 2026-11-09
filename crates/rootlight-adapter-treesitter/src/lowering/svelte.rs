//! Written component markup and child source never imply Svelte runtime binding.

use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind};
use rootlight_ir::{EntityKind, FactDomain};

pub(super) fn written(kind: EntityKind, label: &str) -> bool {
    matches!(
        (kind, label),
        (EntityKind::MarkupElement, "svelte.element.declaration")
            | (EntityKind::MarkupAttribute, "svelte.attribute.declaration")
    )
}

pub(super) fn gap(fact: &SyntaxFact) -> Option<(FactDomain, &'static str)> {
    Some(match (fact.kind(), fact.syntax_kind().as_str()) {
        (SyntaxFactKind::Module, "svelte.file.module") => (
            FactDomain::Relations,
            "svelte-component-runtime-and-template-binding-unavailable",
        ),
        (SyntaxFactKind::Signature, "svelte.invalid_host.signature") => (
            FactDomain::Entities,
            "svelte-complete-native-host-syntax-unavailable",
        ),
        (SyntaxFactKind::Signature, "svelte.template_expression.signature") => (
            FactDomain::Occurrences,
            "svelte-template-expression-and-lexical-binding-unavailable",
        ),
        (SyntaxFactKind::Signature, "svelte.embedded_text.signature") => (
            FactDomain::Entities,
            "svelte-embedded-language-routing-unavailable",
        ),
        (SyntaxFactKind::Signature, "svelte.javascript_subset_unavailable.signature") => (
            FactDomain::Entities,
            "svelte-default-javascript-native-subset-unavailable",
        ),
        (SyntaxFactKind::Signature, "svelte.embedded_limit.signature") => {
            (FactDomain::Entities, "svelte-embedded-analysis-limit")
        }
        (SyntaxFactKind::Signature, "svelte.embedded_parse_error.signature") => {
            (FactDomain::Entities, "svelte-embedded-parse-error")
        }
        (SyntaxFactKind::Signature, "svelte.unmatched_end_tag.signature") => {
            (FactDomain::Entities, "svelte-unmatched-end-tag")
        }
        _ => return None,
    })
}
