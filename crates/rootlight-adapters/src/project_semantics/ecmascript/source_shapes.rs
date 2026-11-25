//! Native-authoritative source shapes never become project name candidates.
//! Exact labels refuse partial bundles; NAME overlap filtering leaves annotation uses intact.

use super::*;

const METHOD_OWNER: &str = "typescript.source_shape_method_owner.signature";
const LITERAL: &str = "typescript.source_type_shape.signature";
const METHOD: &str = "typescript.method_signature.declaration";

pub(in crate::project_semantics) fn named_method_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    if fact.kind() != SyntaxFactKind::Signature {
        return None;
    }
    match fact.syntax_kind().as_str() {
        "typescript.named_interface_method.signature" => Some(EntityKind::Interface),
        "typescript.named_alias_method.signature" => Some(EntityKind::TypeAlias),
        _ => None,
    }
}

pub(in crate::project_semantics) fn is_metadata(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        LITERAL
            | METHOD_OWNER
            | "typescript.named_interface_method.signature"
            | "typescript.named_alias_method.signature"
            | "typescript.identifier_effect.signature"
            | "javascript.identifier_effect.signature"
            | "typescript.member_effect.signature"
            | "javascript.member_effect.signature"
            | "javascript.source_object_shape.signature"
            | "javascript.source_object_member_unavailable.signature"
            | "typescript.pattern_type_shape.signature"
            | "typescript.source_object_shape.signature"
            | "typescript.source_object_member_unavailable.signature"
            | "typescript.source_object_computed_literal.signature"
            | "typescript.source_object_key_expression.signature"
            | "typescript.source_object_spread.signature"
            | "typescript.source_object_spread_operand.signature"
            | "typescript.source_object_parameter_member_key.signature"
            | "typescript.source_object_parameter_member_receiver.signature"
            | "typescript.source_object_parameter_member_name.signature"
            | "typescript.assignment_write.signature"
            | "typescript.assignment_write_pattern.signature"
            | "typescript.computed_type_owner.signature"
            | "typescript.computed_type_body.signature"
            | "typescript.unique_symbol_const.signature"
            | "typescript.unique_symbol_type.signature"
            | "typescript.computed_unique_symbol_target.signature"
    )
}

fn is_member_definition(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.source_shape.property_identifier.definition"
            | "javascript.source_object_field.property_identifier.definition"
            | "javascript.source_object_field.string.definition"
            | "javascript.source_object_field.number.definition"
            | "typescript.source_shape.string.definition"
            | "typescript.computed_source_field.definition"
            | "typescript.source_object_field.property_identifier.definition"
            | "typescript.source_object_field.string.definition"
            | "typescript.source_object_field.number.definition"
    )
}

fn is_native_capture(fact: &SyntaxFact) -> bool {
    is_metadata(fact)
        || is_member_definition(fact)
        || matches!(
            fact.syntax_kind().as_str(),
            "typescript.source_shape_field.declaration"
                | "javascript.object.scope"
                | "javascript.source_object_field.declaration"
                | "javascript.source_object_shape.definition"
                | "typescript.computed_source_field.declaration"
                | "typescript.source_object_field.declaration"
                | "typescript.source_object_shorthand_field.declaration"
                | "typescript.source_object_shorthand_field.definition"
                | "javascript.source_object_shorthand_field.declaration"
                | "javascript.source_object_shorthand_field.definition"
                | "typescript.source_object_computed_field.declaration"
                | "typescript.source_object_computed_field.definition"
                | "typescript.source_object_computed_literal_field.definition"
                | "typescript.source_shape.property_identifier.reference"
                | "typescript.source_shape.string.reference"
                | "typescript.source_type_shape.definition"
                | "typescript.pattern_type_shape.definition"
                | "typescript.source_object_shape.definition"
        )
}

pub(in crate::project_semantics) struct Exclusions {
    names: Vec<SourceSpan>,
    methods: Vec<SourceSpan>,
}

struct MethodWitness<'fact> {
    span: SourceSpan,
    declaration: Option<&'fact SyntaxFact>,
    has_name: bool,
    valid: bool,
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn rooted(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    full: SourceSpan,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut child = fact;
    let mut has_module = false;
    while let Some(parent) = child.parent().and_then(|id| facts_by_id.get(&id)).copied() {
        cancellation.check()?;
        if parent.depth() >= child.depth()
            || !contains(full, parent.span())
            || !contains(parent.span(), child.span())
        {
            return Ok(false);
        }
        if parent.kind() == SyntaxFactKind::Module {
            has_module = parent.span() == full;
        }
        if parent.kind() == SyntaxFactKind::Root {
            return Ok(parent.span() == full && parent.parent().is_none() && has_module);
        }
        child = parent;
    }
    Ok(false)
}

impl Exclusions {
    pub(in crate::project_semantics) fn new(
        facts: &[SyntaxFact],
        maximum_memory: usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut count = 0usize;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            // Shorthand Definitions are native-only captures, but their same-span
            // identifier Reference still reads a lexical value.
            if is_member_definition(fact) {
                count = count.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
            }
        }
        let memory = count
            .checked_mul(std::mem::size_of::<SourceSpan>())
            .ok_or(SinkError::AccountingOverflow)?;
        if memory > maximum_memory {
            return Err(SinkError::StreamLimit {
                resource: ResourceKind::ReportedMemoryBytes,
                observed: memory,
                limit: maximum_memory,
            }
            .into());
        }
        let mut names = Vec::new();
        names
            .try_reserve_exact(count)
            .map_err(|_| SinkError::AllocationFailed)?;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if is_member_definition(fact) {
                names.push(fact.span());
            }
        }
        cancellation.check()?;
        names.sort_unstable();
        names.dedup();
        cancellation.check()?;
        Ok(Self {
            names,
            methods: Vec::new(),
        })
    }

    pub(in crate::project_semantics) fn certify_methods(
        &mut self,
        facts: &[SyntaxFact],
        facts_by_id: &BTreeMap<u64, &SyntaxFact>,
        bytes: &[u8],
        full: SourceSpan,
        maximum_memory: usize,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        let mut slots = 0usize;
        let mut recovered = 0usize;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.syntax_kind().as_str() == METHOD_OWNER {
                slots = slots.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
            } else if fact.kind() == SyntaxFactKind::ErrorRecovery
                && fact.span().file() == full.file()
            {
                recovered = recovered
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
            }
        }
        if slots == 0 {
            return Ok(());
        }
        let memory = slots
            .checked_mul(
                std::mem::size_of::<MethodWitness<'_>>() + std::mem::size_of::<SourceSpan>(),
            )
            .and_then(|bytes| {
                bytes.checked_add(recovered.checked_mul(std::mem::size_of::<(u64, u64)>())?)
            })
            .and_then(|bytes| {
                bytes.checked_add(
                    self.names
                        .capacity()
                        .checked_mul(std::mem::size_of::<SourceSpan>())?,
                )
            })
            .ok_or(SinkError::AccountingOverflow)?;
        if memory > maximum_memory {
            return Err(SinkError::StreamLimit {
                resource: ResourceKind::ReportedMemoryBytes,
                observed: memory,
                limit: maximum_memory,
            }
            .into());
        }
        let mut errors = Vec::new();
        errors
            .try_reserve_exact(recovered)
            .map_err(|_| SinkError::AllocationFailed)?;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() == SyntaxFactKind::ErrorRecovery && fact.span().file() == full.file() {
                errors.push((fact.span().start_byte(), fact.span().end_byte()));
            }
        }
        errors.sort_unstable();
        let mut latest = 0;
        for (index, (_, end)) in errors.iter_mut().enumerate() {
            check_periodically(index, cancellation)?;
            latest = latest.max(*end);
            *end = latest;
        }
        let mut candidates = Vec::new();
        candidates
            .try_reserve_exact(slots)
            .map_err(|_| SinkError::AllocationFailed)?;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.syntax_kind().as_str() != METHOD_OWNER {
                continue;
            }
            let span = fact.span();
            let mut valid = false;
            if fact.kind() == SyntaxFactKind::Signature
                && let Some(owner) = fact.parent().and_then(|id| facts_by_id.get(&id)).copied()
            {
                let body = owner.span();
                let recovery = errors.partition_point(|(start, _)| *start < body.end_byte());
                valid = owner.kind() == SyntaxFactKind::Signature
                    && owner.syntax_kind().as_str() == LITERAL
                    && owner.depth().checked_add(1) == Some(fact.depth())
                    && contains(body, span)
                    && body.start_byte() < span.start_byte()
                    && span.start_byte() < span.end_byte()
                    && span.end_byte() < body.end_byte()
                    && errors[..recovery]
                        .last()
                        .is_none_or(|(_, end)| *end < body.start_byte())
                    && source_text(bytes, body)
                        .is_some_and(|text| text.starts_with('{') && text.ends_with('}'))
                    && rooted(owner, facts_by_id, full, cancellation)?;
            }
            candidates.push(MethodWitness {
                span,
                declaration: None,
                has_name: false,
                valid,
            });
        }
        candidates.sort_unstable_by_key(|row| row.span);
        for index in 1..candidates.len() {
            check_periodically(index, cancellation)?;
            if candidates[index - 1].span == candidates[index].span {
                candidates[index - 1].valid = false;
                candidates[index].valid = false;
            }
        }
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == METHOD
                && let Ok(position) = candidates.binary_search_by_key(&fact.span(), |row| row.span)
            {
                let candidate = &mut candidates[position];
                if candidate.valid
                    && (candidate.declaration.replace(fact).is_some()
                        || !rooted(fact, facts_by_id, full, cancellation)?)
                {
                    candidate.valid = false;
                }
            }
        }
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() != SyntaxFactKind::Occurrence
                || !fact.syntax_kind().as_str().ends_with(".definition")
            {
                continue;
            }
            let Some(parent) = fact.parent().and_then(|id| facts_by_id.get(&id)).copied() else {
                continue;
            };
            if parent.syntax_kind().as_str() != METHOD {
                continue;
            }
            let Ok(position) = candidates.binary_search_by_key(&parent.span(), |row| row.span)
            else {
                continue;
            };
            let candidate = &mut candidates[position];
            if candidate.valid && candidate.declaration == Some(parent) {
                let name = fact.span();
                candidate.valid = !candidate.has_name
                    && matches!(
                        fact.syntax_kind().as_str(),
                        "typescript.property_identifier.definition"
                            | "typescript.identifier.definition"
                    )
                    && parent.depth().checked_add(1) == Some(fact.depth())
                    && contains(parent.span(), name)
                    && name.start_byte() < name.end_byte()
                    && source_text(bytes, name).is_some();
                candidate.has_name = true;
            }
        }
        self.methods
            .try_reserve_exact(slots)
            .map_err(|_| SinkError::AllocationFailed)?;
        for candidate in candidates {
            cancellation.check()?;
            if !candidate.valid || !candidate.has_name {
                continue;
            }
            if let Some(last) = self.methods.last_mut()
                && last.file() == candidate.span.file()
                && candidate.span.start_byte() < last.end_byte()
            {
                if contains(*last, candidate.span) {
                    continue;
                }
                if contains(candidate.span, *last) {
                    *last = candidate.span;
                    continue;
                }
                // Overlapping, non-nested signatures cannot share source authority.
                self.methods.clear();
                return Ok(());
            }
            self.methods.push(candidate.span);
        }
        Ok(())
    }

    pub(in crate::project_semantics) fn owns_method_span(&self, span: SourceSpan) -> bool {
        let position = self.methods.partition_point(|method| {
            (method.file(), method.start_byte()) <= (span.file(), span.start_byte())
        });
        self.methods[..position]
            .last()
            .is_some_and(|method| contains(*method, span))
    }

    pub(in crate::project_semantics) fn skips(&self, fact: &SyntaxFact) -> bool {
        // A missing companion certificate cannot turn this native route into a
        // project Field under the nearest surviving declaration.
        is_native_capture(fact)
            // The complete written signature can follow the native Method,
            // including local declarations and uses of its type parameters.
            || self.owns_method_span(fact.span())
            || (fact.kind() == SyntaxFactKind::Occurrence
                && matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.identifier.reference"
                        | "javascript.identifier.reference"
                        | "javascript.property_identifier.reference"
                        | "javascript.string.reference"
                        | "typescript.property_identifier.reference"
                        | "typescript.string.reference"
                )
                && self.names.binary_search(&fact.span()).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_cancel::CancellationReason;

    fn fact(id: u64, kind: SyntaxFactKind, label: &str, start: u64, end: u64) -> SyntaxFact {
        SyntaxFact::new(
            id,
            None,
            kind,
            SourceSpan::new(FileId::from_bytes([3; 20]), start, end).unwrap(),
            0,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn method_scope_requires_one_direct_rooted_certificate_and_written_name() {
        let source = b"{run(input: T): T;} peer";
        let file = FileId::from_bytes([3; 20]);
        let raw = |id, parent, kind, label, depth, start, end| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let full_end = u64::try_from(source.len()).unwrap();
        let root = raw(
            1,
            None,
            SyntaxFactKind::Root,
            "typescript.program.root",
            0,
            0,
            full_end,
        );
        let module = raw(
            2,
            Some(1),
            SyntaxFactKind::Module,
            "typescript.file.module",
            1,
            0,
            full_end,
        );
        let literal = raw(3, Some(2), SyntaxFactKind::Signature, LITERAL, 2, 0, 19);
        let certificate = raw(
            4,
            Some(3),
            SyntaxFactKind::Signature,
            METHOD_OWNER,
            3,
            1,
            17,
        );
        let method = raw(5, Some(2), SyntaxFactKind::Declaration, METHOD, 2, 1, 17);
        let name = raw(
            6,
            Some(5),
            SyntaxFactKind::Occurrence,
            "typescript.property_identifier.definition",
            3,
            1,
            4,
        );
        let formal = raw(
            7,
            Some(5),
            SyntaxFactKind::Declaration,
            "typescript.parameter.declaration",
            3,
            5,
            10,
        );
        let type_use = raw(
            8,
            Some(5),
            SyntaxFactKind::Occurrence,
            "typescript.type_identifier.reference",
            3,
            12,
            13,
        );
        let peer = raw(
            9,
            Some(2),
            SyntaxFactKind::Occurrence,
            "typescript.type_identifier.reference",
            2,
            20,
            24,
        );
        let make = |facts: &[SyntaxFact]| {
            let cancellation = Cancellation::new();
            let by_id = facts.iter().map(|fact| (fact.local_id(), fact)).collect();
            let mut exclusions = Exclusions::new(facts, 4_096, &cancellation).unwrap();
            exclusions
                .certify_methods(facts, &by_id, source, root.span(), 4_096, &cancellation)
                .unwrap();
            exclusions
        };
        let base = vec![
            root.clone(),
            module,
            literal,
            certificate.clone(),
            method.clone(),
            name.clone(),
            formal.clone(),
            type_use.clone(),
            peer.clone(),
        ];
        let exact = make(&base);
        assert!(exact.skips(&certificate));
        assert!(
            [&method, &name, &formal, &type_use]
                .iter()
                .all(|fact| exact.skips(fact))
        );
        assert!(!exact.skips(&peer));
        for fault in [
            "missing-certificate",
            "missing-name",
            "wrong-owner",
            "duplicate",
            "recovered",
        ] {
            let mut facts = base.clone();
            match fault {
                "missing-certificate" => facts.retain(|fact| fact.local_id() != 4),
                "missing-name" => facts.retain(|fact| fact.local_id() != 6),
                "wrong-owner" => {
                    facts[3] = raw(
                        4,
                        Some(2),
                        SyntaxFactKind::Signature,
                        METHOD_OWNER,
                        2,
                        1,
                        17,
                    )
                }
                "duplicate" => facts.push(raw(
                    10,
                    Some(3),
                    SyntaxFactKind::Signature,
                    METHOD_OWNER,
                    3,
                    1,
                    17,
                )),
                "recovered" => facts.push(raw(
                    10,
                    Some(5),
                    SyntaxFactKind::ErrorRecovery,
                    "typescript.error.error_recovery",
                    3,
                    12,
                    13,
                )),
                _ => unreachable!(),
            }
            let fallback = make(&facts);
            assert!(
                [&method, &name, &formal, &type_use, &peer]
                    .iter()
                    .all(|fact| !fallback.skips(fact)),
                "{fault}"
            );
        }
    }

    #[test]
    fn javascript_static_bundles_preserve_independent_expression_references() {
        let facts = [
            fact(
                1,
                SyntaxFactKind::Occurrence,
                "javascript.source_object_field.property_identifier.definition",
                4,
                9,
            ),
            fact(
                2,
                SyntaxFactKind::Signature,
                "javascript.source_object_member_unavailable.signature",
                20,
                25,
            ),
            fact(
                3,
                SyntaxFactKind::Signature,
                "javascript.source_object_member_unavailable.signature",
                30,
                40,
            ),
            fact(
                4,
                SyntaxFactKind::Signature,
                "javascript.source_object_member_unavailable.signature",
                50,
                60,
            ),
        ];
        let exclusions = Exclusions::new(
            &facts,
            std::mem::size_of::<SourceSpan>(),
            &Cancellation::new(),
        )
        .unwrap();
        for native in &facts {
            assert!(exclusions.skips(native));
        }
        for label in [
            "javascript.identifier.reference",
            "javascript.property_identifier.reference",
            "javascript.string.reference",
        ] {
            assert!(exclusions.skips(&fact(5, SyntaxFactKind::Occurrence, label, 4, 9)));
            assert!(!exclusions.skips(&fact(6, SyntaxFactKind::Occurrence, label, 12, 17)));
        }
        for (start, end) in [(20, 25), (31, 34), (53, 57)] {
            assert!(!exclusions.skips(&fact(
                7,
                SyntaxFactKind::Occurrence,
                "javascript.identifier.reference",
                start,
                end
            )));
        }
        for (label, kind) in [
            ("javascript.object.scope", SyntaxFactKind::Scope),
            (
                "javascript.source_object_shape.signature",
                SyntaxFactKind::Signature,
            ),
            (
                "javascript.source_object_member_unavailable.signature",
                SyntaxFactKind::Signature,
            ),
            (
                "javascript.source_object_shape.definition",
                SyntaxFactKind::Occurrence,
            ),
            (
                "javascript.source_object_field.declaration",
                SyntaxFactKind::Declaration,
            ),
            (
                "javascript.source_object_field.property_identifier.definition",
                SyntaxFactKind::Occurrence,
            ),
            (
                "javascript.source_object_field.string.definition",
                SyntaxFactKind::Occurrence,
            ),
            (
                "javascript.source_object_field.number.definition",
                SyntaxFactKind::Occurrence,
            ),
        ] {
            assert!(exclusions.skips(&fact(8, kind, label, 70, 80)), "{label}");
            assert!(
                !exclusions.skips(&fact(9, kind, &format!("{label}_extra"), 70, 80)),
                "{label}"
            );
        }
    }

    #[test]
    fn incomplete_native_bundles_never_enter_project_fallback() {
        let exclusions = Exclusions::new(&[], 0, &Cancellation::new()).unwrap();
        for label in [
            "typescript.source_shape_field.declaration",
            "typescript.source_shape.property_identifier.definition",
            "typescript.source_shape.string.definition",
            "typescript.source_shape.property_identifier.reference",
            "typescript.source_shape.string.reference",
            "typescript.source_type_shape.signature",
            "typescript.pattern_type_shape.signature",
            "typescript.named_interface_method.signature",
            "typescript.named_alias_method.signature",
            "typescript.source_type_shape.definition",
            "typescript.pattern_type_shape.definition",
            "typescript.computed_source_field.declaration",
            "typescript.computed_source_field.definition",
            "typescript.computed_type_owner.signature",
            "typescript.computed_type_body.signature",
            "typescript.unique_symbol_const.signature",
            "typescript.unique_symbol_type.signature",
            "typescript.computed_unique_symbol_target.signature",
            "typescript.source_object_shape.signature",
            "typescript.source_object_member_unavailable.signature",
            "typescript.source_object_shape.definition",
            "typescript.source_object_field.declaration",
            "typescript.source_object_field.property_identifier.definition",
            "typescript.source_object_field.string.definition",
            "typescript.source_object_field.number.definition",
            "typescript.source_object_shorthand_field.declaration",
            "typescript.source_object_shorthand_field.definition",
            "typescript.source_object_computed_field.declaration",
            "typescript.source_object_computed_field.definition",
            "typescript.source_object_computed_literal_field.definition",
            "typescript.source_object_computed_literal.signature",
            "typescript.source_object_key_expression.signature",
            "typescript.source_object_spread.signature",
            "typescript.source_object_spread_operand.signature",
            "typescript.source_object_parameter_member_key.signature",
            "typescript.source_object_parameter_member_receiver.signature",
            "typescript.source_object_parameter_member_name.signature",
            "typescript.assignment_write.signature",
            "typescript.assignment_write_pattern.signature",
        ] {
            for kind in [
                SyntaxFactKind::Declaration,
                SyntaxFactKind::Occurrence,
                SyntaxFactKind::Signature,
            ] {
                assert!(exclusions.skips(&fact(1, kind, label, 0, 4)), "{label}");
            }
        }
        for label in [
            "typescript.field.declaration",
            "typescript.parameter.declaration",
            "typescript.source_shape_field_extra.declaration",
            "typescript.source_type_shape_extra.signature",
            "typescript.computed_source_field_extra.declaration",
            "typescript.computed_type_owner_extra.signature",
            "typescript.source_object_shape_extra.signature",
            "typescript.source_object_field_extra.declaration",
            "typescript.source_object_shorthand_field_extra.declaration",
            "typescript.source_object_shorthand_field_extra.definition",
            "typescript.source_object_computed_field_extra.declaration",
            "typescript.source_object_computed_field_extra.definition",
            "typescript.source_object_computed_literal_field_extra.definition",
            "typescript.source_object_computed_literal_extra.signature",
            "typescript.source_object_key_expression_extra.signature",
            "typescript.source_object_spread_extra.signature",
            "typescript.source_object_spread_operand_extra.signature",
            "typescript.source_object_parameter_member_key_extra.signature",
            "typescript.source_object_parameter_member_receiver_extra.signature",
            "typescript.source_object_parameter_member_name_extra.signature",
            "typescript.assignment_write_extra.signature",
            "typescript.assignment_write_pattern_extra.signature",
        ] {
            assert!(!exclusions.skips(&fact(1, SyntaxFactKind::Declaration, label, 0, 4)));
        }
    }

    #[test]
    fn exact_member_name_overlap_preserves_independent_annotation_and_import_uses() {
        let definition = fact(
            1,
            SyntaxFactKind::Occurrence,
            "typescript.source_shape.property_identifier.definition",
            4,
            8,
        );
        let exclusions = Exclusions::new(
            &[definition],
            std::mem::size_of::<SourceSpan>(),
            &Cancellation::new(),
        )
        .unwrap();
        for label in [
            "typescript.identifier.reference",
            "typescript.property_identifier.reference",
        ] {
            assert!(exclusions.skips(&fact(2, SyntaxFactKind::Occurrence, label, 4, 8)));
            assert!(!exclusions.skips(&fact(3, SyntaxFactKind::Occurrence, label, 12, 16)));
        }
        for label in [
            "typescript.type_identifier.reference",
            "typescript.type_member_name.reference",
            "typescript.type_export_local.reference",
            "typescript.parameter.declaration",
            "typescript.type_parameter.declaration",
            "typescript.native_import.import",
        ] {
            assert!(
                !exclusions.skips(&fact(4, SyntaxFactKind::Occurrence, label, 4, 8)),
                "{label}"
            );
        }
    }

    #[test]
    fn computed_bracket_names_preserve_inner_key_references() {
        let definition = fact(
            1,
            SyntaxFactKind::Occurrence,
            "typescript.computed_source_field.definition",
            4,
            9,
        );
        let exclusions = Exclusions::new(
            &[definition],
            std::mem::size_of::<SourceSpan>(),
            &Cancellation::new(),
        )
        .unwrap();
        assert!(exclusions.skips(&fact(
            2,
            SyntaxFactKind::Occurrence,
            "typescript.identifier.reference",
            4,
            9,
        )));
        for label in [
            "typescript.identifier.reference",
            "typescript.type_identifier.reference",
            "typescript.native_import.import",
            "typescript.type_parameter.declaration",
        ] {
            assert!(!exclusions.skips(&fact(3, SyntaxFactKind::Occurrence, label, 5, 8)));
        }
    }

    #[test]
    fn object_name_only_profiles_exclude_keys_without_erasing_value_reads() {
        for label in [
            "typescript.source_object_field.property_identifier.definition",
            "typescript.source_object_field.string.definition",
            "typescript.source_object_field.number.definition",
        ] {
            let definition = fact(1, SyntaxFactKind::Occurrence, label, 4, 8);
            let exclusions = Exclusions::new(
                &[definition],
                std::mem::size_of::<SourceSpan>(),
                &Cancellation::new(),
            )
            .unwrap();
            for reference in [
                "typescript.identifier.reference",
                "typescript.property_identifier.reference",
                "typescript.string.reference",
            ] {
                assert!(exclusions.skips(&fact(2, SyntaxFactKind::Occurrence, reference, 4, 8)));
                assert!(!exclusions.skips(&fact(3, SyntaxFactKind::Occurrence, reference, 12, 16)));
            }
            for independent in [
                "typescript.type_identifier.reference",
                "typescript.native_import.import",
            ] {
                assert!(!exclusions.skips(&fact(4, SyntaxFactKind::Occurrence, independent, 4, 8)));
            }
        }
    }

    #[test]
    fn shorthand_profiles_preserve_same_span_values_with_or_without_companions() {
        for family in ["typescript", "javascript"] {
            let declaration = fact(
                1,
                SyntaxFactKind::Declaration,
                &format!("{family}.source_object_shorthand_field.declaration"),
                4,
                8,
            );
            let definition = fact(
                2,
                SyntaxFactKind::Occurrence,
                &format!("{family}.source_object_shorthand_field.definition"),
                4,
                8,
            );
            let value = fact(
                3,
                SyntaxFactKind::Occurrence,
                &format!("{family}.identifier.reference"),
                4,
                8,
            );
            for facts in [
                Vec::new(),
                vec![declaration.clone()],
                vec![definition.clone()],
                vec![declaration.clone(), definition.clone()],
            ] {
                let exclusions = Exclusions::new(&facts, 0, &Cancellation::new()).unwrap();
                assert!(exclusions.skips(&declaration));
                assert!(exclusions.skips(&definition));
                assert!(!exclusions.skips(&value));
            }
            let opaque = fact(
                4,
                SyntaxFactKind::Occurrence,
                &format!("{family}.source_object_field.property_identifier.definition"),
                12,
                16,
            );
            let exclusions = Exclusions::new(
                &[declaration, definition, opaque],
                std::mem::size_of::<SourceSpan>(),
                &Cancellation::new(),
            )
            .unwrap();
            assert!(!exclusions.skips(&value));
            assert!(exclusions.skips(&fact(
                5,
                SyntaxFactKind::Occurrence,
                &format!("{family}.property_identifier.reference"),
                12,
                16,
            )));
        }
    }

    #[test]
    fn computed_object_profiles_preserve_key_and_value_references_without_companions() {
        let declaration = fact(
            1,
            SyntaxFactKind::Declaration,
            "typescript.source_object_computed_field.declaration",
            4,
            24,
        );
        let definition = fact(
            2,
            SyntaxFactKind::Occurrence,
            "typescript.source_object_computed_field.definition",
            4,
            16,
        );
        for facts in [
            Vec::new(),
            vec![declaration.clone()],
            vec![definition.clone()],
            vec![declaration.clone(), definition.clone()],
        ] {
            let exclusions = Exclusions::new(&facts, 0, &Cancellation::new()).unwrap();
            assert!(exclusions.skips(&declaration));
            assert!(exclusions.skips(&definition));
            for (start, end) in [(4, 16), (5, 11), (12, 15), (18, 23)] {
                for label in [
                    "typescript.identifier.reference",
                    "typescript.member_name.reference",
                    "typescript.type_identifier.reference",
                ] {
                    assert!(!exclusions.skips(&fact(
                        3,
                        SyntaxFactKind::Occurrence,
                        label,
                        start,
                        end,
                    )));
                }
            }
        }
    }

    #[test]
    fn literal_computed_profiles_keep_expression_uses_and_refuse_project_signature_fallback() {
        let definition = fact(
            1,
            SyntaxFactKind::Occurrence,
            "typescript.source_object_computed_literal_field.definition",
            4,
            18,
        );
        let literal = fact(
            2,
            SyntaxFactKind::Signature,
            "typescript.source_object_computed_literal.signature",
            5,
            12,
        );
        for facts in [
            Vec::new(),
            vec![definition.clone()],
            vec![literal.clone()],
            vec![definition.clone(), literal.clone()],
        ] {
            let exclusions = Exclusions::new(&facts, 0, &Cancellation::new()).unwrap();
            assert!(exclusions.skips(&definition));
            assert!(exclusions.skips(&literal));
            for (start, end) in [(4, 18), (5, 12), (15, 17), (20, 24)] {
                for label in [
                    "typescript.identifier.reference",
                    "typescript.type_identifier.reference",
                ] {
                    assert!(!exclusions.skips(&fact(
                        3,
                        SyntaxFactKind::Occurrence,
                        label,
                        start,
                        end
                    )));
                }
            }
        }
        assert!(is_metadata(&literal));
        assert!(!is_symbol_signature_fact(&literal));
        assert!(mandatory_project_syntax_fact_ids(&[literal]).contains(&2));
    }

    #[test]
    fn full_shape_metadata_is_retained_separately_from_symbol_headers() {
        for label in [
            "typescript.source_type_shape.signature",
            "typescript.pattern_type_shape.signature",
            "typescript.computed_type_owner.signature",
            "typescript.computed_type_body.signature",
            "typescript.source_object_shape.signature",
            "typescript.source_object_member_unavailable.signature",
            "typescript.source_object_computed_literal.signature",
            "typescript.source_object_key_expression.signature",
            "typescript.source_object_spread.signature",
            "typescript.source_object_spread_operand.signature",
            "typescript.source_object_parameter_member_key.signature",
            "typescript.source_object_parameter_member_receiver.signature",
            "typescript.source_object_parameter_member_name.signature",
            "typescript.assignment_write.signature",
            "typescript.assignment_write_pattern.signature",
        ] {
            let metadata = fact(1, SyntaxFactKind::Signature, label, 0, 20);
            assert!(is_metadata(&metadata));
            assert!(!is_symbol_signature_fact(&metadata));
            assert!(mandatory_project_syntax_fact_ids(&[metadata]).contains(&1));
        }
        assert!(is_symbol_signature_fact(&fact(
            2,
            SyntaxFactKind::Signature,
            "typescript.parameters.signature",
            0,
            2
        )));
        assert!(is_symbol_signature_fact(&fact(
            3,
            SyntaxFactKind::Signature,
            "typescript.source_type_shape_extra.signature",
            0,
            2
        )));
        assert!(is_symbol_signature_fact(&fact(
            4,
            SyntaxFactKind::Signature,
            "typescript.source_object_key_expression_extra.signature",
            0,
            2
        )));
        for label in [
            "typescript.assignment_write_extra.signature",
            "typescript.assignment_write_pattern_extra.signature",
        ] {
            assert!(is_symbol_signature_fact(&fact(
                5,
                SyntaxFactKind::Signature,
                label,
                0,
                2
            )));
        }
    }

    #[test]
    fn exclusion_workspace_and_cancellation_are_bounded() {
        let definition = fact(
            1,
            SyntaxFactKind::Occurrence,
            "typescript.source_shape.string.definition",
            1,
            4,
        );
        let required = std::mem::size_of::<SourceSpan>();
        assert!(
            Exclusions::new(
                std::slice::from_ref(&definition),
                required,
                &Cancellation::new()
            )
            .is_ok()
        );
        assert!(matches!(
            Exclusions::new(&[definition], required - 1, &Cancellation::new()),
            Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::ReportedMemoryBytes, observed, limit })) if observed == required && limit == required - 1
        ));
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            Exclusions::new(&[], 0, &cancelled),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}
