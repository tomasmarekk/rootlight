//! Join native local reads to their own written function variables.
//! Other variable uses and runtime behavior retain explicit binding gaps.

use std::collections::HashMap;

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::SymbolId;
use rootlight_ir::{
    ContainerRef, EntityKind, FactDomain, FactRef, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, RelationEndpoint, RelationPredicate, RelationRecord, SourceRef, SourceSpan,
    derive_relation_record_id,
};

use super::{MaterializedEntity, lexical_reference_relation, provider_failure};

/// Keep native local-read certificates in identity and exact relation accounting.
pub(super) fn required(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "python.local_read.reference" | "python.local_value_read.reference"
        )
}

pub(super) fn local_value_read(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str() == "python.local_value_read.reference"
}

/// Current-source declarations indexed by their exact written function owner.
pub(super) struct LocalTargets<'a> {
    names: HashMap<(SymbolId, &'a str), Option<LocalBinding<'a>>>,
    functions: HashMap<SymbolId, &'a MaterializedEntity>,
    source: &'a SourceRef,
}

#[derive(Clone, Copy)]
struct LocalBinding<'a> {
    entity: &'a MaterializedEntity,
    repeated_assignment: bool,
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span().file() == right.span().file()
}

pub(super) fn scoped_binding(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && rootlight_adapter_sdk::python_scope_binding_role(fact.syntax_kind().as_str()).is_some()
}

pub(super) fn admits_scope_target(
    target: &MaterializedEntity,
    definition: u64,
    reference: &OccurrenceRecord,
    text: &str,
) -> bool {
    let class_method = reference.syntax_kind == "python.written_class_method.call";
    let generic_origin =
        rootlight_adapter_sdk::python_is_generic_origin_call(&reference.syntax_kind);
    let returned_function =
        rootlight_adapter_sdk::python_is_returned_function_call(&reference.syntax_kind);
    let target_name = if class_method {
        text.split_once('.').map(|(_, member)| member.trim_start())
    } else if generic_origin {
        rootlight_adapter_sdk::python_generic_origin_receiver(text)
    } else {
        Some(text)
    };
    let target_kind_matches = if class_method {
        target.record.kind == EntityKind::Method
    } else if generic_origin {
        target.record.kind == EntityKind::Class
    } else if returned_function {
        target.record.kind == EntityKind::Function
    } else if rootlight_adapter_sdk::python_type_parameter_use_role(&reference.syntax_kind)
        .is_some()
    {
        target.record.kind == EntityKind::TypeParameter
    } else if rootlight_adapter_sdk::python_captured_formal_role(&reference.syntax_kind)
        .or_else(|| rootlight_adapter_sdk::python_doctest_formal_role(&reference.syntax_kind))
        .is_some()
    {
        target.record.kind == EntityKind::Parameter
    } else if rootlight_adapter_sdk::python_receiver_field_role(&reference.syntax_kind).is_some() {
        target.record.kind == EntityKind::Field
    } else if rootlight_adapter_sdk::python_doctest_binding_role(&reference.syntax_kind).is_some() {
        matches!(
            target.record.kind,
            EntityKind::Function | EntityKind::Variable
        )
    } else if rootlight_adapter_sdk::python_module_callable_role(&reference.syntax_kind)
        .or_else(|| rootlight_adapter_sdk::python_captured_callable_role(&reference.syntax_kind))
        .is_some()
    {
        matches!(target.record.kind, EntityKind::Function | EntityKind::Class)
    } else {
        target.record.kind == EntityKind::Variable
    };
    rootlight_adapter_sdk::python_scope_binding_role(&reference.syntax_kind) == Some(reference.role)
        && reference.enclosing.is_some()
        && matches!(reference.target, OccurrenceTarget::Unresolved { .. })
        && target_kind_matches
        && target.record.language == "python"
        && target.record.repository == reference.repository
        && target.record.generation == reference.generation
        && target.record.provenance == reference.provenance
        && target.definition_local_id == Some(definition)
        && (returned_function || target_name == Some(target.record.canonical_name.as_str()))
        && target
            .record
            .evidence
            .source
            .as_ref()
            .is_some_and(|source| same_source(source, &reference.source))
}

pub(super) fn scope_relation(
    occurrence: &OccurrenceRecord,
    target: SymbolId,
) -> Result<RelationRecord, AdapterError> {
    let mut relation = lexical_reference_relation(occurrence, target)?;
    match occurrence.role {
        OccurrenceRole::Read => {
            let owner = occurrence
                .enclosing
                .ok_or_else(|| provider_failure("python-directive-read-owner"))?;
            relation.predicate = RelationPredicate::Reads;
            relation.subject = RelationEndpoint::Entity(owner);
            relation
                .evidence
                .derivation
                .try_reserve_exact(3)
                .map_err(|_| SinkError::AllocationFailed)?;
            relation.evidence.derivation.extend([
                FactRef::Entity(owner),
                FactRef::Fact(occurrence.id),
                FactRef::Entity(target),
            ]);
            relation.evidence.derivation.sort_unstable();
            relation.evidence.derivation.dedup();
        }
        OccurrenceRole::Write => {
            relation.predicate = RelationPredicate::Writes;
        }
        OccurrenceRole::TypeUse => {
            relation.predicate = RelationPredicate::UsesType;
        }
        OccurrenceRole::CallSite => {
            relation.predicate = RelationPredicate::Calls;
        }
        _ => return Ok(relation),
    }
    relation.id = derive_relation_record_id(&relation)
        .map_err(|_| provider_failure("python-scope-relation-identity"))?;
    Ok(relation)
}

impl<'a> LocalTargets<'a> {
    /// Index only native local declarations; duplicate owner/name pairs refuse adoption.
    /// Allocation and cancellation failures prevent publication of a partial index.
    pub(super) fn new(
        facts: &[SyntaxFact],
        entities: &'a HashMap<u64, MaterializedEntity>,
        source: &'a SourceRef,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        cancel.check()?;
        let mut names = HashMap::new();
        let mut functions = HashMap::new();
        names
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        functions
            .try_reserve(entities.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for entity in entities.values() {
            cancel.check()?;
            if entity.record.language == "python"
                && matches!(
                    entity.record.kind,
                    EntityKind::Function | EntityKind::Method
                )
            {
                functions.insert(entity.record.id, entity);
            }
        }
        for fact in facts {
            cancel.check()?;
            if fact.kind() != SyntaxFactKind::Declaration
                || !matches!(
                    fact.syntax_kind().as_str(),
                    "python.local_variable.declaration"
                        | "python.directive_variable.declaration"
                        | "python.enclosing_assignment_variable.declaration"
                        | "python.rebound_local_variable.declaration"
                )
            {
                continue;
            }
            let Some(local) = entities.get(&fact.local_id()) else {
                continue;
            };
            let ContainerRef::Entity(owner) = local.direct_parent else {
                continue;
            };
            if local.record.language != "python"
                || local.record.kind != EntityKind::Variable
                || local.definition_local_id.is_none()
                || !local.record.canonical_name.is_ascii()
                || !functions.contains_key(&owner)
                || local
                    .record
                    .evidence
                    .source
                    .as_ref()
                    .is_none_or(|current| !same_source(current, source))
            {
                continue;
            }
            names
                .entry((owner, local.record.canonical_name.as_str()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(LocalBinding {
                    entity: local,
                    repeated_assignment: fact.syntax_kind().as_str()
                        == "python.rebound_local_variable.declaration",
                }));
        }
        Ok(Self {
            names,
            functions,
            source,
        })
    }

    /// Skip a containing assignment while preserving its direct function owner.
    pub(super) fn owner(
        &self,
        nearest: Option<&'a MaterializedEntity>,
    ) -> Option<&'a MaterializedEntity> {
        let nearest = nearest?;
        if matches!(
            nearest.record.kind,
            EntityKind::Function | EntityKind::Method
        ) {
            return self.functions.get(&nearest.record.id).copied();
        }
        let ContainerRef::Entity(owner) = nearest.direct_parent else {
            return None;
        };
        self.functions.get(&owner).copied()
    }

    /// Adopt a native-certified lexical read only in the current same-owner frame.
    /// The caller supplies its physical span; values and dispatch remain unqualified.
    pub(super) fn resolve(
        &self,
        fact: &SyntaxFact,
        physical: SourceSpan,
        occurrence: &OccurrenceRecord,
        owner: Option<&MaterializedEntity>,
        text: &str,
        cancel: &Cancellation,
    ) -> Result<Option<SymbolId>, AdapterError> {
        cancel.check()?;
        let Some(owner) = owner
            .filter(|owner| matches!(owner.record.kind, EntityKind::Function | EntityKind::Method))
        else {
            return Ok(None);
        };
        let Some(owner_source) = owner.record.evidence.source.as_ref() else {
            return Ok(None);
        };
        let expected_role = if local_value_read(fact) {
            OccurrenceRole::Read
        } else {
            OccurrenceRole::Reference
        };
        if !required(fact)
            || occurrence.syntax_kind != fact.syntax_kind().as_str()
            || occurrence.role != expected_role
            || !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            || occurrence.enclosing != Some(owner.record.id)
            || owner.record.language != "python"
            || owner.record.repository != self.source.repository()
            || owner.record.generation != self.source.generation()
            || owner.record.provenance != occurrence.provenance
            || occurrence.repository != self.source.repository()
            || occurrence.generation != self.source.generation()
            || occurrence.file != self.source.span().file()
            || !same_source(&occurrence.source, self.source)
            || !same_source(owner_source, self.source)
            || occurrence.source.span() != physical
            || owner_source.span().start_byte() > physical.start_byte()
            || owner_source.span().end_byte() < physical.end_byte()
            || occurrence.syntactic_text_hash != rootlight_ids::content_hash(text.as_bytes())
        {
            return Ok(None);
        }
        let Some(binding) = self.names.get(&(owner.record.id, text)).copied().flatten() else {
            return Ok(None);
        };
        let local = binding.entity;
        let Some(local_source) = local.record.evidence.source.as_ref() else {
            return Ok(None);
        };
        if local.record.provenance != occurrence.provenance
            || local.record.repository != self.source.repository()
            || local.record.generation != self.source.generation()
            || !same_source(local_source, self.source)
            || local_source.span().start_byte() < owner_source.span().start_byte()
            || local_source.span().end_byte() > owner_source.span().end_byte()
            || (!binding.repeated_assignment
                && local_source.span().end_byte() > physical.start_byte())
        {
            return Ok(None);
        }
        Ok(Some(local.record.id))
    }
}

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    if rootlight_adapter_sdk::is_python_scope_target_marker(fact) {
        return true;
    }
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "python.module_assignment_unavailable.signature"
                | "python.assignment_binding_unavailable.signature"
                | "python.augmented_assignment_binding_unavailable.signature"
                | "python.module_binding_context.signature"
                | "python.module_target.signature"
                | "python.local_assignment_context.signature"
                | "python.conditional_module_assignment_context.signature"
        )
}

pub(super) fn gaps(fact: &SyntaxFact) -> impl Iterator<Item = (FactDomain, &'static str)> {
    let conditional_semantics = matches!(
        fact.syntax_kind().as_str(),
        "python.conditional_module_assignment_context.signature"
            | "python.conditional_module_variable.declaration"
    );
    let local_semantics = matches!(
        fact.syntax_kind().as_str(),
        "python.local_assignment_context.signature"
            | "python.local_binding_unavailable.reference"
            | "python.local_call_unavailable.call"
    );
    let detail = if conditional_semantics {
        Some(
            "python-conditional-module-values-execution-definite-assignment-and-use-binding-unavailable",
        )
    } else if local_semantics {
        Some("python-written-function-local-values-execution-and-reference-binding-unavailable")
    } else if fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "python.assignment_binding_unavailable.signature"
    {
        Some(
            "python-assignment-general-binding-and-nonmodule-or-complex-target-identity-unavailable",
        )
    } else if fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str()
            == "python.augmented_assignment_binding_unavailable.signature"
    {
        Some("python-augmented-write-value-effects-execution-and-read-target-binding-unavailable")
    } else if fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "python.module_binding_context.signature" | "python.module_target.signature"
        )
    {
        Some(
            "python-module-read-proof-is-lexical-only-values-calls-and-dynamic-namespace-semantics-unqualified",
        )
    } else if metadata(fact) && !rootlight_adapter_sdk::is_python_scope_target_marker(fact) {
        Some("python-module-assignment-name-uniqueness-syntax-or-complete-native-proof-unavailable")
    } else if fact.kind() == SyntaxFactKind::Declaration
        && fact.syntax_kind().as_str() == "python.module_variable.declaration"
    {
        Some(
            "python-written-module-variable-runtime-rebinding-aliases-and-general-reference-resolution-unavailable",
        )
    } else if matches!(
        fact.syntax_kind().as_str(),
        "python.module_binding_unavailable.reference" | "python.module_call_unavailable.call"
    ) {
        Some("python-written-module-variable-use-and-call-target-binding-unavailable")
    } else {
        None
    };
    [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ]
    .into_iter()
    .filter_map(move |domain| {
        if (local_semantics || conditional_semantics) && domain == FactDomain::Entities {
            None
        } else {
            detail.map(|detail| (domain, detail))
        }
    })
}
