//! Close a source-owned anonymous constructor without changing lexical binding identity.

use super::javascript_const_receivers::output;
use super::*;
use rootlight_ir::ContainerRef;

#[test]
fn local_constructor_retains_the_variable_and_calls_the_written_anonymous_body() {
    let original = "(function(){var Vessel=function(n){this.value=n;};return new Vessel(1);})()";
    let changed = original.replace("return new", "Vessel=another;return new");
    for (source, exact) in [
        (original, true),
        (changed.as_str(), false),
        (original, true),
    ] {
        let result = output(source.as_bytes(), EncodingId::utf8());
        let doc = result.document();
        let variable = doc
            .entities
            .iter()
            .find(|e| e.canonical_name == "Vessel" && e.kind == EntityKind::Variable)
            .unwrap();
        let callee = source.rfind("Vessel").unwrap() as u64;
        let occurrence = doc
            .occurrences
            .iter()
            .find(|o| o.role == OccurrenceRole::CallSite && o.source.span().start_byte() == callee)
            .unwrap();
        let functions = doc
            .entities
            .iter()
            .filter(|e| {
                e.canonical_name == "<anonymous>"
                    && e.kind == EntityKind::Function
                    && e.container == Some(ContainerRef::Entity(variable.id))
            })
            .collect::<Vec<_>>();
        let edges = doc
            .relations
            .iter()
            .filter(|r| {
                r.predicate == RelationPredicate::Calls
                    && r.subject == RelationEndpoint::Occurrence(occurrence.id)
            })
            .collect::<Vec<_>>();
        assert!(
            doc.occurrences
                .iter()
                .any(|o| o.role == OccurrenceRole::Reference
                    && o.source.span() == occurrence.source.span())
        );
        if exact {
            assert_eq!(functions.len(), 1);
            let function = functions[0];
            let keyword = source.find("function(n)").unwrap() as u64;
            assert!(
                doc.occurrences
                    .iter()
                    .any(|o| o.role == OccurrenceRole::Definition
                        && o.source.span().start_byte() == keyword
                        && o.source.span().end_byte() == keyword + 8
                        && o.target
                            == OccurrenceTarget::Resolved {
                                symbol: function.id
                            })
            );
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Resolved {
                    symbol: function.id
                }
            );
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].object, RelationEndpoint::Entity(function.id));
        } else {
            assert!(functions.is_empty() && edges.is_empty());
            assert!(matches!(
                occurrence.target,
                OccurrenceTarget::Unresolved { .. }
            ));
        }
    }
}

#[test]
fn dynamic_or_shadowed_functions_keep_their_existing_source_roles() {
    for body in [
        "var C=function(){}; [C]=[another];new C();",
        "var C=function(){}; ({c:C}=other);new C();",
        "var C=function(){}; function nested(C){new C();}",
        "var C=function(){}; function nested(){new C();}",
        "var C=function(){}; {let C=other;new C();}",
        "var C=function(){}; eval('C=other');new C();",
        "var C=function(){}; with(other){new C();}",
        "var C=async function(){}; new C();",
        "var C=function*(){}; new C();",
        "var C=()=>{}; new C();",
        "var C=function Named(){}; new C();",
        "new C(); var C=function(){};",
        "var C=function(){}; pass(C);",
    ] {
        let source = format!("(function(){{{body}}})()");
        let result = output(source.as_bytes(), EncodingId::utf8());
        let doc = result.document();
        assert!(
            doc.occurrences
                .iter()
                .all(|site| site.syntax_kind != "javascript.bound_function_constructor.call"),
            "{body}"
        );
        assert!(
            doc.occurrences
                .iter()
                .all(|site| site.syntax_kind != "javascript.bound_function_keyword.definition"),
            "{body}"
        );
    }
}
