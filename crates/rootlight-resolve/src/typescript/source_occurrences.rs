//! One source-frame census supplies Definition, computed-key and member witnesses.
//! It is local to a resolver call; owned key/member replacements and JSX appends
//! update their witnesses before the remaining consumers reuse this census.

use std::collections::BTreeMap;

use rootlight_cancel::Cancellation;
use rootlight_ids::{FactId, SymbolId};
use rootlight_ir::{OccurrenceRecord, OccurrenceRole, OccurrenceTarget, SourceSpan};

#[cfg(test)]
use rootlight_ir::ExtensionEnvelope;

use crate::ResolutionError;

#[derive(Clone, Copy)]
struct Witness {
    ordinal: usize,
    id: FactId,
}

pub(crate) struct SourceOccurrences {
    definitions: BTreeMap<SymbolId, Option<Witness>>,
    key_references: BTreeMap<SourceSpan, Option<Witness>>,
    lexical_references: BTreeMap<SourceSpan, Option<Witness>>,
    package_calls: BTreeMap<SourceSpan, Option<Witness>>,
    aliased_import_sites: BTreeMap<(SourceSpan, OccurrenceRole), Option<Witness>>,
    umd_type_sites: BTreeMap<SourceSpan, Option<Witness>>,
    export_equals_sites: BTreeMap<SourceSpan, Option<Witness>>,
    umd_constructor_calls: BTreeMap<SourceSpan, Option<Witness>>,
    umd_constructor_definitions: BTreeMap<SourceSpan, Option<Witness>>,
    member_references: BTreeMap<SourceSpan, Option<Witness>>,
    member_export_references: BTreeMap<SourceSpan, Option<Witness>>,
    member_assignments: BTreeMap<SourceSpan, Option<Witness>>,
    member_compounds: BTreeMap<(SourceSpan, OccurrenceRole), Option<Witness>>,
    address: usize,
    length: usize,
    preparation_work: usize,
}

impl SourceOccurrences {
    #[cfg(test)]
    pub(crate) fn needed(extensions: &[ExtensionEnvelope]) -> bool {
        extensions.iter().any(|envelope| {
            matches!(
                envelope.namespace.as_str(),
                rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
                    | rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE
                    | rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
                    | rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
                    | rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn required_work(extensions: &[ExtensionEnvelope], occurrences: usize) -> usize {
        if Self::needed(extensions) {
            occurrences
        } else {
            0
        }
    }

    #[cfg(test)]
    pub(crate) fn build(
        occurrences: &[OccurrenceRecord],
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_lexical(occurrences, false, cancellation)
    }

    #[cfg(test)]
    pub(crate) fn build_with_lexical(
        occurrences: &[OccurrenceRecord],
        include_lexical: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_bindings(occurrences, include_lexical, false, cancellation)
    }

    #[cfg(test)]
    pub(crate) fn build_with_bindings(
        occurrences: &[OccurrenceRecord],
        include_lexical: bool,
        include_members: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_binding_sites(
            occurrences,
            include_lexical,
            include_members,
            false,
            false,
            false,
            cancellation,
        )
    }

    pub(super) fn build_with_binding_sites(
        occurrences: &[OccurrenceRecord],
        include_lexical: bool,
        include_members: bool,
        include_package_calls: bool,
        include_legacy_bindings: bool,
        include_aliased_imports: bool,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        cancellation.check()?;
        let mut definitions = BTreeMap::new();
        let mut key_references = BTreeMap::new();
        let mut lexical_references = BTreeMap::new();
        let mut package_calls = BTreeMap::new();
        let mut aliased_import_sites = BTreeMap::new();
        let mut umd_type_sites = BTreeMap::new();
        let mut export_equals_sites = BTreeMap::new();
        let mut umd_constructor_calls = BTreeMap::new();
        let mut umd_constructor_definitions = BTreeMap::new();
        let mut member_references = BTreeMap::new();
        let mut member_export_references = BTreeMap::new();
        let mut member_assignments = BTreeMap::new();
        let mut member_compounds = BTreeMap::new();
        for (ordinal, occurrence) in occurrences.iter().enumerate() {
            cancellation.check()?;
            let witness = Witness {
                ordinal,
                id: occurrence.id,
            };
            if occurrence.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
            {
                definitions
                    .entry(symbol)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if occurrence.role == OccurrenceRole::Reference
                && occurrence.syntax_kind == super::KEY_REFERENCE
            {
                key_references
                    .entry(occurrence.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if include_members
                && occurrence.role == OccurrenceRole::Reference
                && occurrence.syntax_kind == super::property::REFERENCE
            {
                member_references
                    .entry(occurrence.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if include_members
                && occurrence.role == OccurrenceRole::Reference
                && occurrence.syntax_kind == "typescript.export_name.reference"
            {
                super::umd::unique(
                    &mut member_export_references,
                    occurrence.source.span(),
                    witness,
                );
            }
            if include_members
                && occurrence.role == OccurrenceRole::Write
                && occurrence.syntax_kind == super::property::ASSIGNMENT_WRITE
            {
                member_assignments
                    .entry(occurrence.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            } else if include_members
                && super::property::paired_member_operator(occurrence).is_some()
            {
                member_compounds
                    .entry((occurrence.source.span(), occurrence.role))
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if include_package_calls && super::package_globals::is_call(occurrence) {
                package_calls
                    .entry(occurrence.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if (include_lexical || include_package_calls || include_legacy_bindings)
                && occurrence.role == OccurrenceRole::Reference
                && occurrence.syntax_kind == super::package_globals::REFERENCE
            {
                lexical_references
                    .entry(occurrence.source.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(witness));
            }
            if (include_aliased_imports && occurrence.role == OccurrenceRole::Definition)
                || ((include_aliased_imports || include_legacy_bindings)
                    && super::aliased_imports::is_site(occurrence))
            {
                super::umd::unique(
                    &mut aliased_import_sites,
                    (occurrence.source.span(), occurrence.role),
                    witness,
                );
            }
            if include_legacy_bindings {
                let span = occurrence.source.span();
                if super::umd::is_site(occurrence) {
                    super::umd::unique(&mut umd_type_sites, span, witness);
                }
                if super::export_equals::is_site(occurrence)
                    && matches!(
                        &occurrence.target,
                        OccurrenceTarget::Candidates {
                            symbols,
                            total_count: 2,
                            completeness: rootlight_ir::CoverageStatus::Complete,
                        } if symbols.len() == 2
                    )
                {
                    super::umd::unique(&mut export_equals_sites, span, witness);
                }
                if super::umd_constructor_alias::is_call(occurrence) {
                    super::umd::unique(&mut umd_constructor_calls, span, witness);
                } else if super::umd_constructor_alias::is_definition(occurrence) {
                    super::umd::unique(&mut umd_constructor_definitions, span, witness);
                }
            }
        }
        Ok(Self {
            definitions,
            key_references,
            lexical_references,
            package_calls,
            aliased_import_sites,
            umd_type_sites,
            export_equals_sites,
            umd_constructor_calls,
            umd_constructor_definitions,
            member_references,
            member_export_references,
            member_assignments,
            member_compounds,
            address: occurrences.as_ptr() as usize,
            length: occurrences.len(),
            preparation_work: occurrences.len(),
        })
    }

    pub(crate) const fn preparation_work(&self) -> usize {
        self.preparation_work
    }

    pub(crate) fn has_member_assignments(&self) -> bool {
        !self.member_assignments.is_empty() || !self.member_compounds.is_empty()
    }

    pub(crate) fn check_frame(
        &self,
        occurrences: &[OccurrenceRecord],
    ) -> Result<(), ResolutionError> {
        if self.address != occurrences.as_ptr() as usize || self.length != occurrences.len() {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        Ok(())
    }

    pub(crate) fn append_jsx_reference(
        &mut self,
        occurrences: &mut Vec<OccurrenceRecord>,
        occurrence: OccurrenceRecord,
    ) -> Result<(), ResolutionError> {
        self.check_frame(occurrences)?;
        if occurrence.role != OccurrenceRole::Reference
            || occurrence.syntax_kind != super::jsx::REFERENCE
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        // Check the old allocation before reserving: growth may move the Vec,
        // while no Definition or key census entry changes during this append.
        occurrences
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        occurrences.push(occurrence);
        self.address = occurrences.as_ptr() as usize;
        self.length = occurrences.len();
        Ok(())
    }

    pub(crate) fn definition<'a>(
        &self,
        symbol: SymbolId,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        self.check_frame(occurrences).ok()?;
        let witness = self.definitions.get(&symbol)?.as_ref()?;
        let occurrence = occurrences.get(witness.ordinal)?;
        (occurrence.id == witness.id
            && occurrence.role == OccurrenceRole::Definition
            && occurrence.target == OccurrenceTarget::Resolved { symbol })
        .then_some(occurrence)
    }

    pub(crate) fn key_reference<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        self.check_frame(occurrences).ok()?;
        let witness = self.key_references.get(&span)?.as_ref()?;
        let occurrence = occurrences.get(witness.ordinal)?;
        (occurrence.id == witness.id
            && occurrence.role == OccurrenceRole::Reference
            && occurrence.syntax_kind == super::KEY_REFERENCE
            && occurrence.source.span() == span)
            .then_some(occurrence)
    }

    pub(crate) fn lexical_reference<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        self.lexical_reference_site(span, occurrences)
            .map(|(_, row)| row)
    }

    pub(super) fn lexical_reference_site<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        let (ordinal, row) = self.binding_site(&self.lexical_references, span, occurrences)?;
        (row.role == OccurrenceRole::Reference
            && row.syntax_kind == super::package_globals::REFERENCE)
            .then_some((ordinal, row))
    }

    pub(super) fn umd_type_site<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.binding_site(&self.umd_type_sites, span, occurrences)
    }

    pub(super) fn export_equals_site<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.binding_site(&self.export_equals_sites, span, occurrences)
    }

    pub(super) fn umd_constructor_call<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.binding_site(&self.umd_constructor_calls, span, occurrences)
    }

    pub(super) fn umd_constructor_definition<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.binding_site(&self.umd_constructor_definitions, span, occurrences)
    }

    pub(super) fn aliased_import_site<'a>(
        &self,
        key: (SourceSpan, OccurrenceRole),
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        self.check_frame(occurrences).ok()?;
        self.current_alias_site(key, occurrences)
    }

    /// Pins a single native row even when unrelated work has changed the enclosing vector.
    pub(crate) fn current_alias_site<'a>(
        &self,
        key: (SourceSpan, OccurrenceRole),
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        let witness = self.aliased_import_sites.get(&key)?.as_ref()?;
        let row = occurrences.get(witness.ordinal)?;
        (row.id == witness.id
            && (row.source.span(), row.role) == key
            && (row.role == OccurrenceRole::Definition || super::aliased_imports::is_site(row)))
        .then_some(row)
    }

    fn binding_site<'a>(
        &self,
        sites: &BTreeMap<SourceSpan, Option<Witness>>,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.check_frame(occurrences).ok()?;
        let witness = sites.get(&span)?.as_ref()?;
        let row = occurrences.get(witness.ordinal)?;
        (row.id == witness.id && row.source.span() == span).then_some((witness.ordinal, row))
    }

    pub(super) fn package_call_pair<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord, &'a OccurrenceRecord)> {
        let (ordinal, reference) = self.lexical_reference_site(span, occurrences)?;
        let witness = self.package_calls.get(&span)?.as_ref()?;
        let call = occurrences.get(witness.ordinal)?;
        (call.id == witness.id
            && super::package_globals::is_call(call)
            && call.source.span() == span)
            .then_some((ordinal, reference, call))
    }

    pub(crate) fn member_reference<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        self.check_frame(occurrences).ok()?;
        let witness = self.member_references.get(&span)?.as_ref()?;
        let occurrence = occurrences.get(witness.ordinal)?;
        (occurrence.id == witness.id
            && occurrence.role == OccurrenceRole::Reference
            && occurrence.syntax_kind == super::property::REFERENCE
            && occurrence.source.span() == span)
            .then_some(occurrence)
    }

    pub(super) fn member_export_reference<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<&'a OccurrenceRecord> {
        let (_, site) = self.binding_site(&self.member_export_references, span, occurrences)?;
        (site.role == OccurrenceRole::Reference
            && site.syntax_kind == "typescript.export_name.reference")
            .then_some(site)
    }

    /// Locates a unique parser assignment witness at its original ordinal.
    pub(super) fn member_assignment<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<(usize, &'a OccurrenceRecord)> {
        self.check_frame(occurrences).ok()?;
        let witness = self.member_assignments.get(&span)?.as_ref()?;
        let occurrence = occurrences.get(witness.ordinal)?;
        (occurrence.id == witness.id
            && occurrence.role == OccurrenceRole::Write
            && occurrence.syntax_kind == super::property::ASSIGNMENT_WRITE
            && occurrence.source.span() == span)
            .then_some((witness.ordinal, occurrence))
    }

    /// Locates the unique Write and Read at their original frame ordinals.
    pub(super) fn member_compound<'a>(
        &self,
        span: SourceSpan,
        occurrences: &'a [OccurrenceRecord],
    ) -> Option<[(usize, &'a OccurrenceRecord); 2]> {
        self.check_frame(occurrences).ok()?;
        if self.member_assignments.contains_key(&span) {
            return None;
        }
        let at = |role| {
            let witness = self.member_compounds.get(&(span, role))?.as_ref()?;
            let occurrence = occurrences.get(witness.ordinal)?;
            (occurrence.id == witness.id && occurrence.source.span() == span)
                .then_some((witness.ordinal, occurrence))
        };
        let write = at(OccurrenceRole::Write)?;
        let read = at(OccurrenceRole::Read)?;
        super::property::paired_member_effects(read.1, write.1).then_some([write, read])
    }

    pub(crate) fn replace_member_reference(
        &mut self,
        occurrences: &mut [OccurrenceRecord],
        before: &OccurrenceRecord,
        after: OccurrenceRecord,
    ) -> Result<(), ResolutionError> {
        self.check_frame(occurrences)?;
        let witness = self
            .member_references
            .get_mut(&before.source.span())
            .and_then(Option::as_mut)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if occurrences.get(witness.ordinal) != Some(before)
            || witness.id != before.id
            || after.role != before.role
            || after.source != before.source
            || after.syntax_kind != before.syntax_kind
            || after.enclosing != before.enclosing
            || after.evidence != before.evidence
            || after.syntactic_text_hash != before.syntactic_text_hash
            || after.confidence != before.confidence
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        witness.id = after.id;
        occurrences[witness.ordinal] = after;
        Ok(())
    }

    pub(crate) fn replace_local_reference(
        &mut self,
        occurrences: &mut [OccurrenceRecord],
        before: &OccurrenceRecord,
        after: OccurrenceRecord,
    ) -> Result<(), ResolutionError> {
        self.check_frame(occurrences)?;
        let witness = self
            .lexical_references
            .get_mut(&before.source.span())
            .and_then(Option::as_mut)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if occurrences.get(witness.ordinal) != Some(before)
            || witness.id != before.id
            || after.role != before.role
            || after.source != before.source
            || after.syntax_kind != before.syntax_kind
            || after.enclosing != before.enclosing
            || after.evidence != before.evidence
            || after.syntactic_text_hash != before.syntactic_text_hash
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        witness.id = after.id;
        occurrences[witness.ordinal] = after;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rootlight_cancel::CancellationReason;
    use rootlight_ids::{FileId, GenerationId, RepositoryId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef};

    use super::*;

    #[test]
    fn local_reference_replacement_updates_only_the_owned_witness() {
        let before = occurrence(
            21,
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        );
        let peer = occurrence(
            22,
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        );
        let mut rows = vec![before.clone(), peer.clone()];
        let mut census =
            SourceOccurrences::build_with_lexical(&rows, true, &Cancellation::new()).unwrap();
        let mut after = before.clone();
        after.id = FactId::from_bytes([31; 20]);
        after.provenance = FactId::from_bytes([32; 20]);
        after.target = OccurrenceTarget::Resolved {
            symbol: SymbolId::from_bytes([33; 20]),
        };
        census
            .replace_local_reference(&mut rows, &before, after.clone())
            .unwrap();
        assert_eq!(
            census.lexical_reference(before.source.span(), &rows),
            Some(&after)
        );
        assert_eq!(
            census.lexical_reference(peer.source.span(), &rows),
            Some(&peer)
        );
        assert!(
            census
                .replace_local_reference(&mut rows, &before, after.clone())
                .is_err()
        );
        let mut wrong_owner = after.clone();
        wrong_owner.enclosing = Some(SymbolId::from_bytes([34; 20]));
        assert!(
            census
                .replace_local_reference(&mut rows, &after, wrong_owner)
                .is_err()
        );
        let duplicate = vec![before.clone(), before];
        let census =
            SourceOccurrences::build_with_lexical(&duplicate, true, &Cancellation::new()).unwrap();
        assert!(
            census
                .lexical_reference(duplicate[0].source.span(), &duplicate)
                .is_none()
        );
    }

    fn occurrence(id: u8, role: OccurrenceRole, syntax: &str) -> OccurrenceRecord {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"key");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, u64::from(id), u64::from(id) + 1).unwrap(),
            hash,
            None,
        );
        OccurrenceRecord {
            id: FactId::from_bytes([id; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role,
            enclosing: None,
            target: OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([id; 20]),
            },
            syntactic_text_hash: hash,
            syntax_kind: syntax.to_owned(),
            provenance: FactId::from_bytes([9; 20]),
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        }
    }

    #[test]
    fn compound_member_census_requires_unique_matching_roles() {
        let mut write = occurrence(
            15,
            OccurrenceRole::Write,
            "typescript.unproved_member_add_write.reference",
        );
        write.evidence.source = Some(SourceRef::new(
            write.repository,
            write.generation,
            SourceSpan::new(write.file, 10, 20).unwrap(),
            write.source.content_hash(),
            None,
        ));
        let mut read = write.clone();
        read.id = FactId::from_bytes([16; 20]);
        read.role = OccurrenceRole::Read;
        read.syntax_kind = "typescript.unproved_member_add_read.reference".to_owned();
        let span = write.source.span();
        let cancellation = Cancellation::new();
        let rows = [read.clone(), write.clone()];
        let census =
            SourceOccurrences::build_with_bindings(&rows, false, true, &cancellation).unwrap();
        assert_eq!(
            census.member_compound(span, &rows),
            Some([(1, &rows[1]), (0, &rows[0])])
        );

        let mut wrong_operator = read.clone();
        wrong_operator.syntax_kind =
            "typescript.unproved_member_subtract_read.reference".to_owned();
        let mut wrong_parser = read.clone();
        wrong_parser.provenance = FactId::from_bytes([20; 20]);
        for rows in [
            vec![write.clone()],
            vec![write.clone(), read.clone(), read.clone()],
            vec![write.clone(), wrong_operator],
            vec![write.clone(), wrong_parser],
        ] {
            let census =
                SourceOccurrences::build_with_bindings(&rows, false, true, &cancellation).unwrap();
            assert!(census.member_compound(span, &rows).is_none());
        }

        for operator in ["subscript_add", "prefix_increment", "logical_and", "delete"] {
            let mut excluded = read.clone();
            excluded.syntax_kind = format!("typescript.unproved_member_{operator}_read.reference");
            assert!(super::super::property::paired_member_operator(&excluded).is_none());
        }
    }

    fn mixed() -> Vec<OccurrenceRecord> {
        vec![
            occurrence(
                10,
                OccurrenceRole::Definition,
                "typescript.computed_source_field.definition",
            ),
            occurrence(
                11,
                OccurrenceRole::Definition,
                "typescript.jsx_name.definition",
            ),
            occurrence(12, OccurrenceRole::Reference, super::super::KEY_REFERENCE),
        ]
    }

    #[test]
    fn mixed_key_and_jsx_census_survives_only_the_owned_reference_append() {
        let mut occurrences = mixed().into_boxed_slice().into_vec();
        assert_eq!(occurrences.capacity(), occurrences.len());
        let original_capacity = occurrences.capacity();
        let cancellation = Cancellation::new();
        let mut census = SourceOccurrences::build(&occurrences, &cancellation).unwrap();
        let field = SymbolId::from_bytes([10; 20]);
        let element = SymbolId::from_bytes([11; 20]);
        let key = occurrences[2].source.span();
        assert_eq!(
            census.definition(field, &occurrences).unwrap().id,
            occurrences[0].id
        );
        assert_eq!(
            census.definition(element, &occurrences).unwrap().id,
            occurrences[1].id
        );
        assert_eq!(
            census.key_reference(key, &occurrences).unwrap().id,
            occurrences[2].id
        );
        let mut work = crate::engine::ResolutionWorkBudget::new(3);
        work.consume_many(census.preparation_work()).unwrap();
        assert_eq!(work.consumed(), 3);
        census
            .append_jsx_reference(
                &mut occurrences,
                occurrence(13, OccurrenceRole::Reference, super::super::jsx::REFERENCE),
            )
            .unwrap();
        assert!(occurrences.capacity() > original_capacity);
        assert!(census.definition(field, &occurrences).is_some());
        assert!(census.definition(element, &occurrences).is_some());
        assert!(census.key_reference(key, &occurrences).is_some());
        assert_eq!(census.preparation_work(), 3);
        assert_eq!(
            work.consumed(),
            3,
            "witness lookups do not repeat the census"
        );
    }

    #[test]
    fn duplicate_definitions_and_key_spans_stay_unavailable() {
        let mut occurrences = mixed();
        let mut other_language = occurrences[0].clone();
        other_language.id = FactId::from_bytes([20; 20]);
        other_language.syntax_kind = "javascript.identifier.definition".to_owned();
        occurrences.push(other_language);
        occurrences.push(occurrences[2].clone());
        let census = SourceOccurrences::build(&occurrences, &Cancellation::new()).unwrap();
        assert!(
            census
                .definition(SymbolId::from_bytes([10; 20]), &occurrences)
                .is_none()
        );
        assert!(
            census
                .definition(SymbolId::from_bytes([11; 20]), &occurrences)
                .is_some()
        );
        assert!(
            census
                .key_reference(occurrences[2].source.span(), &occurrences)
                .is_none()
        );
    }

    #[test]
    fn different_frames_changed_witnesses_and_new_definitions_are_refused() {
        let mut occurrences = mixed();
        let cancellation = Cancellation::new();
        let mut census = SourceOccurrences::build(&occurrences, &cancellation).unwrap();
        assert!(census.check_frame(&occurrences.clone()).is_err());
        occurrences.swap(0, 1);
        assert!(
            census
                .definition(SymbolId::from_bytes([10; 20]), &occurrences)
                .is_none()
        );
        occurrences.swap(0, 1);
        let key = occurrences[2].source.span();
        occurrences[2].id = FactId::from_bytes([30; 20]);
        assert!(census.key_reference(key, &occurrences).is_none());
        let before = occurrences.len();
        assert!(
            census
                .append_jsx_reference(
                    &mut occurrences,
                    occurrence(
                        14,
                        OccurrenceRole::Definition,
                        "typescript.identifier.definition"
                    ),
                )
                .is_err()
        );
        assert_eq!(occurrences.len(), before);
    }

    #[test]
    fn cancellation_and_the_exact_census_budget_remain_bounded() {
        let occurrences = mixed();
        let cancellation = Cancellation::new();
        cancellation.cancel(CancellationReason::ClientRequest);
        assert!(matches!(
            SourceOccurrences::build(&occurrences, &cancellation),
            Err(ResolutionError::Cancelled(_))
        ));
        let census = SourceOccurrences::build(&occurrences, &Cancellation::new()).unwrap();
        let mut short = crate::engine::ResolutionWorkBudget::new(2);
        assert!(matches!(
            short.consume_many(census.preparation_work()),
            Err(ResolutionError::WorkLimit { maximum: 2 })
        ));
    }
    #[test]
    fn mixed_stage_budget_pays_one_census_and_each_jsx_append_bound() {
        let occurrences = mixed();
        let mut document = rootlight_ir::NormalizedIrDocument::empty(
            occurrences[0].repository,
            occurrences[0].generation,
        );
        document.occurrences = occurrences;
        for namespace in [
            rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE,
            rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE,
        ] {
            document.extensions.push(ExtensionEnvelope {
                id: FactId::from_bytes([40; 20]),
                repository: document.repository,
                generation: document.generation,
                namespace: namespace.to_owned(),
                version: "1".to_owned(),
                criticality: rootlight_ir::ExtensionCriticality::Critical,
                payload: "{}".to_owned(),
                provenance: FactId::from_bytes([9; 20]),
                evidence: FactEvidence {
                    source: None,
                    derivation: Vec::new(),
                },
            });
        }
        let source_work =
            SourceOccurrences::required_work(&document.extensions, document.occurrences.len());
        let extensions =
            super::super::ExtensionPreparation::build(&document.extensions, &Cancellation::new())
                .unwrap();
        let jsx_work = super::super::jsx::required_work(&document, &extensions).unwrap()
            + extensions.preparation_work();
        assert_eq!(source_work, 3);
        assert_eq!(
            jsx_work, 4,
            "two envelope visits, one JSX payload unit, one append slot"
        );
        let mut exact = crate::engine::ResolutionWorkBudget::new(7);
        exact.consume_many(source_work).unwrap();
        let census = SourceOccurrences::build(&document.occurrences, &Cancellation::new()).unwrap();
        assert!(
            census
                .definition(SymbolId::from_bytes([10; 20]), &document.occurrences)
                .is_some()
        );
        assert!(
            census
                .definition(SymbolId::from_bytes([11; 20]), &document.occurrences)
                .is_some()
        );
        exact.consume_many(jsx_work).unwrap();
        assert_eq!(exact.remaining(), 0);
        let mut short = crate::engine::ResolutionWorkBudget::new(6);
        short.consume_many(source_work).unwrap();
        assert!(matches!(
            short.consume_many(jsx_work),
            Err(ResolutionError::WorkLimit { maximum: 6 })
        ));
        document.extensions.pop();
        let extensions =
            super::super::ExtensionPreparation::build(&document.extensions, &Cancellation::new())
                .unwrap();
        assert_eq!(
            super::super::jsx::required_work(&document, &extensions).unwrap(),
            0
        );
        assert_eq!(SourceOccurrences::required_work(&document.extensions, 3), 3);
        document.extensions.clear();
        assert_eq!(SourceOccurrences::required_work(&document.extensions, 3), 0);
    }
}
