//! Formal receiver targets survive structural/project reconciliation and storage.
//! A bound receiver does not certify its member name or an evaluated computed key.

use super::*;
use rootlight_ir::{ContainerRef, EvidenceKind, ProducerKind, RelationEndpoint};

const PATH: &str = "receivers.ts";
const SOURCE: &str = concat!(
    "export function suite() {\n",
    "  function makeInstance(options: any) {\n",
    "    return new Vue({\n",
    "      template: options.parentTemp,\n",
    "      provide: { [options.attr]: options.value },\n",
    "      child: options.childTemp\n",
    "    });\n",
    "  }\n",
    "  return makeInstance;\n",
    "}\n",
);
const MEMBERS: [&str; 4] = ["parentTemp", "attr", "value", "childTemp"];

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
    mode: FirstSliceIndexMode,
) -> (SymbolId, SymbolId) {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == PATH)
        .unwrap();
    assert_eq!(file.content_hash, content_hash(text.as_bytes()));
    let source = |start: usize, end: usize| {
        SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(
                file.id,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            )
            .unwrap(),
            file.content_hash,
            None,
        )
    };
    let function = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Function && entity.canonical_name == "makeInstance"
        })
        .unwrap();
    let parameters = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Parameter
                && entity.canonical_name == "options"
                && entity.container == Some(ContainerRef::Entity(function.id))
        })
        .collect::<Vec<_>>();
    assert_eq!(parameters.len(), 1);
    let parameter = parameters[0];
    // Deep keeps the project producer's same-site records and Definition
    // convention; both paths must retain the actual lexical Parameter target.
    let (definition_owner, producer_kind, tier, reference_confidence) = match mode {
        FirstSliceIndexMode::Structural => {
            (function.id, ProducerKind::Parser, AnalysisTier::TierD, 900)
        }
        FirstSliceIndexMode::Deep => (
            parameter.id,
            ProducerKind::Derivation,
            AnalysisTier::TierB,
            850,
        ),
    };
    let start = text.find("makeInstance(options").unwrap() + "makeInstance(".len();
    let name = source(start, start + "options".len());
    let explanation = service
        .symbol_explain(receipt.generation, parameter.id, &deadline())
        .unwrap();
    assert!(explanation.data.execution.is_complete());
    assert_eq!(explanation.data.entity, *parameter);
    let definitions = explanation
        .data
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source == name
                && site.target
                    == (OccurrenceTarget::Resolved {
                        symbol: parameter.id,
                    })
        })
        .collect::<Vec<_>>();
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].enclosing, Some(definition_owner));
    assert_eq!(definitions[0].provenance, parameter.provenance);
    assert_eq!(definitions[0].evidence.source, parameter.evidence.source);
    let provenance = document
        .provenance
        .iter()
        .find(|row| row.id == parameter.provenance)
        .unwrap();
    assert_eq!(provenance.producer_kind, producer_kind);
    assert_eq!(provenance.tier, tier);
    assert_eq!(parameter.tier, tier);
    let mut reads = vec![name];
    for member in MEMBERS {
        let written = format!("options.{member}");
        let start = text.find(&written).unwrap();
        let receiver = source(start, start + "options".len());
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == receiver)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "one written receiver for {member}");
        let site = sites[0];
        assert_eq!(site.syntax_kind, "typescript.identifier.reference");
        assert_eq!(site.syntactic_text_hash, content_hash(b"options"));
        assert_eq!(site.enclosing, Some(function.id));
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved {
                symbol: parameter.id
            }
        );
        assert_eq!(site.confidence.get(), reference_confidence);
        assert_eq!(site.provenance, parameter.provenance);
        assert_eq!(site.evidence.source.as_ref(), Some(&receiver));
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1);
        let edge = edges[0];
        assert_eq!(edge.object, RelationEndpoint::Entity(parameter.id));
        assert_eq!(edge.confidence, site.confidence);
        assert_eq!(edge.provenance, site.provenance);
        assert_eq!(edge.evidence_kind, EvidenceKind::Derived);
        assert_eq!(edge.evidence.source.as_ref(), Some(&receiver));
        assert!(edge.evidence.derivation.is_empty());
        assert!(
            explanation
                .data
                .occurrences
                .iter()
                .any(|row| row.id == site.id)
        );
        assert!(
            explanation
                .data
                .relations
                .iter()
                .any(|row| row.id == edge.id)
        );
        let member_source = source(start + "options.".len(), start + written.len());
        let members = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::Reference && row.source == member_source)
            .collect::<Vec<_>>();
        assert_eq!(members.len(), 1);
        assert!(matches!(
            members[0].target,
            OccurrenceTarget::Unresolved { .. }
        ));
        reads.extend([receiver, member_source]);
    }
    let computed = text.find("[options.attr]: options.value").unwrap();
    let full = source(computed, computed + "[options.attr]: options.value".len());
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.detail == "typescript-computed-key-identity-unavailable"
                    && gap.domain == rootlight_ir::FactDomain::Relations
                    && gap.source == full
                    && gap.evidence.source.as_ref() == Some(&full)
            })
            .count(),
        0
    );
    let expressions = document
        .extensions
        .iter()
        .filter(|row| {
            row.namespace == rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
                && row.evidence.source.as_ref() == Some(&full)
        })
        .collect::<Vec<_>>();
    assert_eq!(expressions.len(), 1);
    let expression =
        rootlight_ir::decode_typescript_object_key_expression_envelope(expressions[0]).unwrap();
    assert_eq!(
        expression.value,
        rootlight_ir::TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
            parameter: parameter.id,
            receiver: source(computed + 1, computed + 8).span(),
            member_name: source(computed + 9, computed + 13).span(),
        }
    );
    reads.push(full);
    let read = service
        .source_read_with_options_and_budget(
            receipt.generation,
            reads.clone(),
            SourceReadOptions::new()
                .with_context_lines_before(0)
                .with_context_lines_after(0)
                .with_encoding(SourceEncoding::Bytes),
            FirstSliceBudget::default(),
            &deadline(),
        )
        .unwrap();
    assert!(read.data.execution.is_complete());
    assert_eq!(read.data.chunks.len(), reads.len());
    for (chunk, expected) in read.data.chunks.iter().zip(&reads) {
        assert_eq!(&chunk.reference, expected);
        assert_eq!(
            chunk.bytes,
            text.as_bytes()[usize::try_from(expected.span().start_byte()).unwrap()
                ..usize::try_from(expected.span().end_byte()).unwrap()]
        );
    }
    (function.id, parameter.id)
}

#[test]
fn plain_and_typed_formal_receivers_bind_without_member_or_key_identity() {
    for text in [SOURCE.to_owned(), SOURCE.replace("options: any", "options")] {
        for mode in [FirstSliceIndexMode::Structural, FirstSliceIndexMode::Deep] {
            let root = durable_test_tempdir();
            fs::write(root.path().join(PATH), &text).unwrap();
            let mut service = FirstSliceService::new_with_storage(
                2,
                MAX_RETAINED_SOURCE_BYTES,
                None,
                Some(super::typescript_computed_methods::source_project()),
            )
            .unwrap();
            let receipt = service
                .index_repository_with_mode(root.path(), mode, &deadline())
                .unwrap();
            inspect(&service, &receipt, &text, mode);
        }
    }
}

#[test]
fn native_formal_receiver_bindings_survive_noop_edits_restore_and_reopen() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 4\n"),
        4,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service.index_repository(root.path(), &deadline()).unwrap();
    let expected = inspect(&service, &first, SOURCE, FirstSliceIndexMode::Structural);
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(
        inspect(&service, &noop, SOURCE, FirstSliceIndexMode::Structural),
        expected
    );
    let changed = format!(
        "// λ😀 retained source prefix\n{}",
        SOURCE.replace("return new Vue", "/* body edit */ return new Vue")
    );
    fs::write(root.path().join(PATH), &changed).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(
        inspect(&service, &edited, &changed, FirstSliceIndexMode::Structural),
        expected
    );
    fs::write(root.path().join(PATH), SOURCE).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(
        inspect(&service, &restored, SOURCE, FirstSliceIndexMode::Structural),
        expected
    );
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_eq!(
        reopened.active_generation_for(restored.repository),
        Some(restored.generation)
    );
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(
            inspect(&reopened, receipt, text, FirstSliceIndexMode::Structural),
            expected
        );
    }
    assert_eq!(
        reopened
            .index_repository(root.path(), &deadline())
            .unwrap()
            .generation,
        restored.generation
    );
}

#[test]
fn refused_formal_profiles_do_not_gain_native_receiver_edges() {
    for (formal, body) in [
        ("options = peer", "return options.value"),
        ("options?: any", "return options.value"),
        ("...options: any[]", "return options.value"),
        ("options: any", "options = peer; return options.value"),
        (
            "options: any",
            "if (peer) { const options = peer; return options.value }",
        ),
        ("options: any", "return (() => options.value)()"),
        ("options: any", "eval('options'); return options.value"),
    ] {
        let text = format!("export function make({formal}) {{ {body}; }}\n");
        let root = durable_test_tempdir();
        fs::write(root.path().join(PATH), &text).unwrap();
        let mut service = FirstSliceService::new(2).unwrap();
        let receipt = service.index_repository(root.path(), &deadline()).unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let start = text.find("options.value").unwrap();
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == u64::try_from(start).unwrap()
                    && site.source.span().end_byte()
                        == u64::try_from(start + "options".len()).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "receiver is retained for {formal}: {body}");
        assert_eq!(sites[0].syntax_kind, "typescript.identifier.reference");
        assert!(
            !document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(sites[0].id)
                    && document.provenance.iter().any(|producer| {
                        producer.id == edge.provenance
                            && producer.producer_kind == ProducerKind::Parser
                    })
            }),
            "refused profile must not gain native receiver authority: {formal}: {body}"
        );
    }
}
