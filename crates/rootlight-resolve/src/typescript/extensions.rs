//! Per-call extension views shared by the TypeScript proof consumers.
//! Ordinal witnesses keep the large identity-claim inventory borrowed, while
//! authenticated compiler packets are decoded once for the unchanged frame.

use std::cell::OnceCell;
use std::collections::BTreeMap;

use rootlight_cancel::Cancellation;
use rootlight_ids::{FactId, SymbolId};
use rootlight_ir::{ExtensionEnvelope, FactRef, ProvenanceRecord};

use super::compiler::{Capture, is_capture_producer};
use crate::ResolutionError;

#[derive(Clone, Copy)]
pub(super) struct Witness {
    ordinal: usize,
    id: FactId,
}

impl Witness {
    pub(super) fn get<'a>(
        self,
        extensions: &'a [ExtensionEnvelope],
        namespace: &str,
    ) -> Result<&'a ExtensionEnvelope, ResolutionError> {
        extensions
            .get(self.ordinal)
            .filter(|envelope| envelope.id == self.id && envelope.namespace == namespace)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)
    }
}

/// Compiler and structural witnesses collected by the final package remap.
pub(crate) struct CaptureCensus {
    address: usize,
    length: usize,
    count: usize,
    payload_work: usize,
    provenance: Option<(usize, usize)>,
    producer_ordinals: BTreeMap<FactId, usize>,
}

impl CaptureCensus {
    pub(crate) fn new(extensions: &[ExtensionEnvelope]) -> Self {
        Self {
            address: extensions.as_ptr() as usize,
            length: extensions.len(),
            count: 0,
            payload_work: 0,
            provenance: None,
            producer_ordinals: BTreeMap::new(),
        }
    }

    pub(crate) fn with_provenance(mut self, provenance: &[ProvenanceRecord]) -> Self {
        self.provenance = Some((provenance.as_ptr() as usize, provenance.len()));
        self
    }

    pub(crate) fn observe_producer(&mut self, ordinal: usize, record: &ProvenanceRecord) {
        if is_capture_producer(record)
            || (record.language == "typescript"
                && record.rule.as_deref() == Some("rootlight.project-structural.v1"))
        {
            self.producer_ordinals.insert(record.id, ordinal);
        }
    }

    pub(super) fn producers(
        &self,
        provenance: &[ProvenanceRecord],
    ) -> Option<&BTreeMap<FactId, usize>> {
        (self.provenance == Some((provenance.as_ptr() as usize, provenance.len())))
            .then_some(&self.producer_ordinals)
    }

    pub(crate) fn observe(&mut self, envelope: &ExtensionEnvelope) {
        if envelope.namespace == rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE {
            self.count += 1;
            self.payload_work += envelope.payload.len().div_ceil(4096);
        }
    }

    pub(super) fn work(&self, extensions: &[ExtensionEnvelope]) -> Option<(usize, usize)> {
        (self.address == extensions.as_ptr() as usize && self.length == extensions.len())
            .then_some((self.count, self.payload_work))
    }
}

pub(crate) struct ExtensionPreparation {
    address: usize,
    length: usize,
    pub(super) imports: Vec<Witness>,
    pub(super) modules: Vec<Witness>,
    pub(super) keys: Vec<Witness>,
    pub(super) jsx: Vec<Witness>,
    pub(super) properties: Vec<Witness>,
    pub(super) property_captures: Vec<Witness>,
    pub(super) library_keys: Vec<Witness>,
    pub(super) local_keys: Vec<Witness>,
    pub(super) chunks: Vec<Witness>,
    pub(super) claims: BTreeMap<SymbolId, Option<Witness>>,
    capture_payload_work: usize,
    jsx_payload_work: usize,
    property_payload_work: usize,
    property_parent_work: usize,
    library_key_payload_work: usize,
    local_key_payload_work: usize,
    largest_claim_payload_work: usize,
    capture: OnceCell<Option<Capture>>,
    #[cfg(test)]
    capture_checks: std::cell::Cell<usize>,
}

impl ExtensionPreparation {
    pub(crate) fn build(
        extensions: &[ExtensionEnvelope],
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let mut preparation = Self {
            address: extensions.as_ptr() as usize,
            length: extensions.len(),
            imports: Vec::new(),
            modules: Vec::new(),
            keys: Vec::new(),
            jsx: Vec::new(),
            properties: Vec::new(),
            property_captures: Vec::new(),
            library_keys: Vec::new(),
            local_keys: Vec::new(),
            chunks: Vec::new(),
            claims: BTreeMap::new(),
            capture_payload_work: 0,
            jsx_payload_work: 0,
            property_payload_work: 0,
            property_parent_work: 0,
            library_key_payload_work: 0,
            local_key_payload_work: 0,
            largest_claim_payload_work: 0,
            capture: OnceCell::new(),
            #[cfg(test)]
            capture_checks: std::cell::Cell::new(0),
        };
        for (ordinal, envelope) in extensions.iter().enumerate() {
            cancellation.check()?;
            let payload_work = envelope.payload.len().div_ceil(4096);
            let selected_payload = match envelope.namespace.as_str() {
                rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE => {
                    Some(&mut preparation.jsx_payload_work)
                }
                rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE
                | rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE => {
                    preparation.property_parent_work = preparation
                        .property_parent_work
                        .checked_add(envelope.evidence.derivation.len())
                        .ok_or(ResolutionError::CountOverflow)?;
                    Some(&mut preparation.property_payload_work)
                }
                rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE => {
                    Some(&mut preparation.library_key_payload_work)
                }
                rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE => {
                    Some(&mut preparation.local_key_payload_work)
                }
                rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE => {
                    Some(&mut preparation.capture_payload_work)
                }
                rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE => {
                    preparation.largest_claim_payload_work =
                        preparation.largest_claim_payload_work.max(payload_work);
                    None
                }
                _ => None,
            };
            if let Some(work) = selected_payload {
                *work = work
                    .checked_add(payload_work)
                    .ok_or(ResolutionError::CountOverflow)?;
            }
            let witness = Witness {
                ordinal,
                id: envelope.id,
            };
            let destination = match envelope.namespace.as_str() {
                rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE => &mut preparation.imports,
                rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE => &mut preparation.modules,
                rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE => &mut preparation.keys,
                rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE => &mut preparation.jsx,
                rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_NAMESPACE => &mut preparation.properties,
                rootlight_ir::TYPESCRIPT_COMPILER_PROPERTY_CAPTURE_NAMESPACE => {
                    &mut preparation.property_captures
                }
                rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE => {
                    &mut preparation.library_keys
                }
                rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE => {
                    &mut preparation.local_keys
                }
                rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE => &mut preparation.chunks,
                rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE => {
                    if let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice() {
                        preparation
                            .claims
                            .entry(*symbol)
                            .and_modify(|entry| *entry = None)
                            .or_insert(Some(witness));
                    }
                    continue;
                }
                _ => continue,
            };
            destination
                .try_reserve(1)
                .map_err(|_| ResolutionError::CountOverflow)?;
            destination.push(witness);
        }
        cancellation.check()?;
        Ok(preparation)
    }

    pub(crate) fn check_frame(
        &self,
        extensions: &[ExtensionEnvelope],
    ) -> Result<(), ResolutionError> {
        if self.address != extensions.as_ptr() as usize || self.length != extensions.len() {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        Ok(())
    }

    pub(super) fn get<'a>(
        &self,
        witness: Witness,
        extensions: &'a [ExtensionEnvelope],
        namespace: &str,
    ) -> Result<&'a ExtensionEnvelope, ResolutionError> {
        self.check_frame(extensions)?;
        witness.get(extensions, namespace)
    }

    pub(super) fn records<'a>(
        &self,
        witnesses: &[Witness],
        extensions: &'a [ExtensionEnvelope],
        namespace: &str,
    ) -> Result<Vec<&'a ExtensionEnvelope>, ResolutionError> {
        self.check_frame(extensions)?;
        witnesses
            .iter()
            .map(|witness| self.get(*witness, extensions, namespace))
            .collect()
    }

    pub(super) fn cached_capture(&self) -> Option<&Capture> {
        self.capture.get().and_then(Option::as_ref)
    }

    pub(super) fn capture<'a>(
        &'a self,
        files: &BTreeMap<rootlight_ids::FileId, &rootlight_ir::FileRecord>,
        provenance: &BTreeMap<FactId, &rootlight_ir::ProvenanceRecord>,
        extensions: &[ExtensionEnvelope],
        cancellation: &Cancellation,
    ) -> Result<Option<&'a Capture>, ResolutionError> {
        self.check_frame(extensions)?;
        if self.capture.get().is_none() {
            let capture =
                super::compiler::capture(files, provenance, extensions, self, cancellation)?;
            self.capture
                .set(capture)
                .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
        }
        let Some(capture) = self.capture.get().and_then(Option::as_ref) else {
            return Ok(None);
        };
        #[cfg(test)]
        self.capture_checks.set(self.capture_checks.get() + 1);
        capture.check_frame(files, provenance, extensions, cancellation)?;
        Ok(Some(capture))
    }

    pub(crate) fn preparation_work(&self) -> usize {
        if self.jsx.is_empty()
            && self.properties.is_empty()
            && self.library_keys.is_empty()
            && self.local_keys.is_empty()
            && (self.imports.is_empty() || (self.modules.is_empty() && self.keys.is_empty()))
        {
            0
        } else {
            self.length
        }
    }

    pub(crate) fn property_work(&self) -> Result<usize, ResolutionError> {
        if self.properties.is_empty() {
            return Ok(0);
        }
        self.capture_payload_work
            .checked_add(self.property_payload_work)
            .and_then(|work| work.checked_add(self.properties.len()))
            .and_then(|work| work.checked_add(self.property_captures.len()))
            .and_then(|work| work.checked_add(self.property_parent_work))
            .ok_or(ResolutionError::CountOverflow)
    }

    pub(crate) fn jsx_work(&self) -> Result<usize, ResolutionError> {
        if self.jsx.is_empty() {
            return Ok(0);
        }
        self.capture_payload_work
            .checked_add(self.jsx_payload_work)
            .and_then(|work| work.checked_add(self.jsx.len()))
            .ok_or(ResolutionError::CountOverflow)
    }

    pub(crate) fn library_key_work(&self) -> Result<usize, ResolutionError> {
        if self.library_keys.is_empty() {
            return Ok(0);
        }
        // Selection decodes at most the Field and object claim for each site.
        // Reserve their largest current payload before allocating typed proofs.
        self.library_keys
            .len()
            .checked_mul(2)
            .and_then(|claims| claims.checked_mul(self.largest_claim_payload_work))
            .and_then(|work| work.checked_add(self.capture_payload_work))
            .and_then(|work| work.checked_add(self.library_key_payload_work))
            .and_then(|work| work.checked_add(self.library_keys.len()))
            .ok_or(ResolutionError::CountOverflow)
    }

    pub(crate) fn shared_capture_work(&self) -> usize {
        self.capture_payload_work
    }

    pub(crate) fn local_key_work(&self) -> Result<usize, ResolutionError> {
        if self.local_keys.is_empty() {
            return Ok(0);
        }
        self.local_keys
            .len()
            .checked_mul(3)
            .and_then(|claims| claims.checked_mul(self.largest_claim_payload_work))
            .and_then(|work| work.checked_add(self.capture_payload_work))
            .and_then(|work| work.checked_add(self.local_key_payload_work))
            .and_then(|work| work.checked_add(self.local_keys.len()))
            .ok_or(ResolutionError::CountOverflow)
    }

    pub(crate) fn selection_families(&self) -> usize {
        usize::from(!self.jsx.is_empty())
            + usize::from(!self.properties.is_empty())
            + usize::from(!self.library_keys.is_empty())
            + usize::from(!self.local_keys.is_empty())
    }

    pub(crate) fn has_library_and_local(&self) -> bool {
        !self.library_keys.is_empty() && !self.local_keys.is_empty()
    }

    #[cfg(test)]
    pub(super) fn capture_checks(&self) -> usize {
        self.capture_checks.get()
    }

    pub(crate) fn has_shared_selections(&self) -> bool {
        self.selection_families() > 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{ExtensionCriticality, FactEvidence};

    fn envelope(id: u8, namespace: &str, symbol: Option<SymbolId>) -> ExtensionEnvelope {
        ExtensionEnvelope {
            id: FactId::from_bytes([id; 20]),
            repository: RepositoryId::from_bytes([1; 16]),
            generation: GenerationId::from_bytes([2; 20]),
            namespace: namespace.to_owned(),
            version: "1".to_owned(),
            criticality: ExtensionCriticality::Noncritical,
            payload: "{}".to_owned(),
            provenance: FactId::from_bytes([3; 20]),
            evidence: FactEvidence {
                source: None,
                derivation: symbol.map(FactRef::Entity).into_iter().collect(),
            },
        }
    }

    #[test]
    fn namespace_census_charges_headers_once_and_preserves_duplicate_claims() {
        let symbol = SymbolId::from_bytes([7; 20]);
        let extensions = vec![
            envelope(10, rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE, None),
            envelope(11, rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE, None),
            envelope(12, rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE, None),
            envelope(13, rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE, None),
            envelope(
                14,
                rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE,
                Some(symbol),
            ),
            envelope(
                15,
                rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE,
                Some(symbol),
            ),
        ];
        let prepared = ExtensionPreparation::build(&extensions, &Cancellation::new()).unwrap();
        assert_eq!(prepared.preparation_work(), extensions.len());
        assert_eq!(prepared.jsx_work().unwrap(), 2);
        assert!(prepared.claims.get(&symbol).unwrap().is_none());
        for (rows, namespace) in [
            (
                &prepared.imports,
                rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE,
            ),
            (
                &prepared.modules,
                rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE,
            ),
            (
                &prepared.keys,
                rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE,
            ),
            (
                &prepared.jsx,
                rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE,
            ),
        ] {
            let selected = prepared.records(rows, &extensions, namespace).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].namespace, namespace);
        }
    }

    #[test]
    fn extension_views_refuse_reallocation_length_and_selected_identity_changes() {
        let mut extensions = vec![envelope(
            10,
            rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE,
            None,
        )];
        let prepared = ExtensionPreparation::build(&extensions, &Cancellation::new()).unwrap();
        assert!(prepared.check_frame(&extensions.clone()).is_err());
        let witness = prepared.jsx[0];
        extensions[0].id = FactId::from_bytes([11; 20]);
        assert!(
            prepared
                .get(
                    witness,
                    &extensions,
                    rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE
                )
                .is_err()
        );
        extensions[0].id = FactId::from_bytes([10; 20]);
        extensions[0].namespace = rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE.to_owned();
        assert!(
            prepared
                .get(
                    witness,
                    &extensions,
                    rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE
                )
                .is_err()
        );
        extensions.clear();
        assert!(prepared.check_frame(&extensions).is_err());
    }

    #[test]
    fn selected_payloads_keep_header_growth_and_ignore_unconsumed_namespace_bytes() {
        let symbol = SymbolId::from_bytes([9; 20]);
        let mut extensions = vec![
            envelope(1, rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE, None),
            envelope(
                2,
                rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE,
                None,
            ),
            envelope(3, rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE, None),
            envelope(
                4,
                rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE,
                Some(symbol),
            ),
        ];
        let prepared = ExtensionPreparation::build(&extensions, &Cancellation::new()).unwrap();
        assert_eq!(prepared.preparation_work(), 4);
        assert_eq!(prepared.jsx_work().unwrap(), 3);
        assert_eq!(prepared.library_key_work().unwrap(), 5);
        let mut unrelated = envelope(5, "unrelated.large-payload", None);
        unrelated.payload = "x".repeat(128 * 1024);
        extensions.push(unrelated);
        let prepared = ExtensionPreparation::build(&extensions, &Cancellation::new()).unwrap();
        assert_eq!(prepared.preparation_work(), 5);
        assert_eq!(prepared.jsx_work().unwrap(), 3);
        assert_eq!(prepared.library_key_work().unwrap(), 5);
        extensions[0].payload = "x".repeat(4097);
        extensions[1].payload = "x".repeat(4097);
        extensions[2].payload = "x".repeat(4097);
        extensions[3].payload = "x".repeat(4097);
        let prepared = ExtensionPreparation::build(&extensions, &Cancellation::new()).unwrap();
        assert_eq!(prepared.preparation_work(), 5);
        assert_eq!(prepared.jsx_work().unwrap(), 5);
        assert_eq!(prepared.library_key_work().unwrap(), 9);
        assert_eq!(prepared.shared_capture_work(), 2);
    }

    #[test]
    fn cancelled_extension_preparation_never_produces_a_reusable_view() {
        let cancellation = Cancellation::new();
        cancellation.cancel(CancellationReason::ClientRequest);
        assert!(matches!(
            ExtensionPreparation::build(&[], &cancellation),
            Err(ResolutionError::Cancelled(_))
        ));
    }
    #[test]
    fn occurrence_census_runs_only_after_successful_work_reservation() {
        let extensions = vec![envelope(
            10,
            rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE,
            None,
        )];
        let cancellation = Cancellation::new();
        let refused = super::super::Preparation::build_with_preflight(
            &extensions,
            &[],
            &cancellation,
            |required| {
                assert_eq!(required, 1);
                cancellation.cancel(CancellationReason::ClientRequest);
                crate::engine::ResolutionWorkBudget::new(0).consume_many(required)
            },
        );
        assert!(matches!(
            refused,
            Err(ResolutionError::WorkLimit { maximum: 0 })
        ));

        let cancellation = Cancellation::new();
        let reserved = super::super::Preparation::build_with_preflight(
            &extensions,
            &[],
            &cancellation,
            |_| {
                cancellation.cancel(CancellationReason::ClientRequest);
                Ok(())
            },
        );
        assert!(
            matches!(reserved, Err(ResolutionError::Cancelled(_))),
            "source census must start after, rather than before, reservation"
        );
    }
}
