//! Anonymous callable and callable-type formals keep their own source ownership.
//! Named TypeScript signatures and identities must agree with native lowering
//! and remain stable when those anonymous formals change only the function body.

use super::*;
use rootlight_ids::SymbolId;

const BEFORE: &str = "function stable(value: number) { return value }\n";

fn named_identity(path: &str, source: &str) -> (SymbolId, SymbolId) {
    let fixture = ProjectFixture::new([path], [source], SemanticProjectLanguage::TypeScript);
    assert_real_parser_symbol_identity(
        &fixture,
        "typescript",
        &[
            (EntityKind::Function, "stable"),
            (EntityKind::Parameter, "value"),
        ],
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let named = |kind, name| {
        let entities = document
            .entities
            .iter()
            .filter(|entity| entity.kind == kind && entity.canonical_name == name)
            .collect::<Vec<_>>();
        assert_eq!(entities.len(), 1, "one exact {kind:?} {name}");
        entities[0]
    };
    let function = named(EntityKind::Function, "stable");
    let value = named(EntityKind::Parameter, "value");
    let claims = document
        .extensions
        .iter()
        .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
        .filter(|claim| claim.symbol == function.id)
        .collect::<Vec<_>>();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].signature_discriminator.as_slice(),
        b"(value:number)"
    );
    if let Some(start) = source.find("inner:") {
        let inner = named(EntityKind::Parameter, "inner");
        assert_ne!(inner.id, value.id);
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: inner.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].source.span(),
            span(fixture.snapshots[0].file(), start, start + 5)
        );
        assert_eq!(
            definitions[0].source.content_hash(),
            content_hash(source.as_bytes())
        );
    }
    (function.id, value.id)
}

#[test]
fn typescript_named_signatures_exclude_nested_runtime_formals() {
    let after =
        "function stable(value: number) { consume((inner: number) => inner); return value }\n";
    assert_eq!(
        named_identity("runtime.ts", BEFORE),
        named_identity("runtime.ts", after)
    );
}

#[test]
fn typescript_named_signatures_exclude_nested_callable_type_formals() {
    let after = "function stable(value: number) { consume({} as (inner: string) => string); return value }\n";
    assert_eq!(
        named_identity("types.tsx", BEFORE),
        named_identity("types.tsx", after)
    );
}
