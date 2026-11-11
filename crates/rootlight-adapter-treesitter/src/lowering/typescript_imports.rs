//! Exact TypeScript import-source fields with admitted transient ownership.
//! Only a flat source-span index survives across imports; decoded module strings
//! are consumed one at a time and never retained in a second repository-sized map.

use std::mem::size_of;

use rootlight_adapter_sdk::{AdapterError, ResourceKind, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::FactId;
use rootlight_ir::{ExtensionEnvelope, FactRef, SourceRef, SourceSpan, TypeScriptModuleImport};

pub(super) enum Capture {
    Available(TypeScriptModuleImport),
    ResourceLimit,
    Unavailable,
}

#[derive(Default)]
pub(super) struct Fields {
    spans: Vec<SourceSpan>,
    base_bytes: usize,
    retained_bytes: usize,
    memory_limit: usize,
    pub(super) modeled_peak: usize,
}

fn add(left: usize, right: usize) -> Result<usize, AdapterError> {
    left.checked_add(right)
        .ok_or_else(|| SinkError::AccountingOverflow.into())
}

fn multiply(left: usize, right: usize) -> Result<usize, AdapterError> {
    left.checked_mul(right)
        .ok_or_else(|| SinkError::AccountingOverflow.into())
}

impl Fields {
    pub(super) fn new(
        facts: &[SyntaxFact],
        base_bytes: usize,
        memory_limit: usize,
        setup_peak: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut count = 0usize;
        for fact in facts {
            cancellation.check()?;
            if source_field(fact) {
                count = add(count, 1)?;
            }
        }
        let mut fields = Self {
            base_bytes,
            memory_limit,
            ..Self::default()
        };
        fields.peak(multiply(count, size_of::<SourceSpan>())?)?;
        fields
            .spans
            .try_reserve_exact(count)
            .map_err(|_| SinkError::AllocationFailed)?;
        fields.peak(0)?;
        for fact in facts {
            cancellation.check()?;
            if source_field(fact) {
                fields.spans.push(fact.span());
            }
        }
        *setup_peak = (*setup_peak).max(fields.modeled_peak);
        fields.peak(multiply(
            crate::runtime::sort_scratch_capacity(fields.spans.len()),
            size_of::<SourceSpan>(),
        )?)?;
        crate::runtime::sort_cancellable_by(&mut fields.spans, cancellation, |left, right| {
            left.start_byte().cmp(&right.start_byte())
        })?;
        fields.peak(0)?;
        *setup_peak = (*setup_peak).max(fields.modeled_peak);
        Ok(fields)
    }

    fn live_bytes(&self) -> Result<usize, AdapterError> {
        add(
            add(
                self.base_bytes,
                multiply(self.spans.capacity(), size_of::<SourceSpan>())?,
            )?,
            self.retained_bytes,
        )
    }

    fn peak(&mut self, temporary: usize) -> Result<(), AdapterError> {
        let observed = add(self.live_bytes()?, temporary)?;
        if observed > self.memory_limit {
            return Err(super::stream_limit(
                ResourceKind::ReportedMemoryBytes,
                observed,
                self.memory_limit,
            ));
        }
        self.modeled_peak = self.modeled_peak.max(observed);
        Ok(())
    }

    pub(super) fn capture<'text>(
        &mut self,
        fact: &SyntaxFact,
        mut text: impl FnMut(SourceSpan) -> Result<&'text str, AdapterError>,
        maximum: usize,
        cancellation: &Cancellation,
    ) -> Result<Capture, AdapterError> {
        cancellation.check()?;
        if !is_import(fact) {
            return Ok(Capture::Unavailable);
        }
        let span = fact.span();
        let first = self
            .spans
            .partition_point(|literal| literal.start_byte() < span.start_byte());
        let last = self
            .spans
            .partition_point(|literal| literal.start_byte() < span.end_byte());
        cancellation.check()?;
        if last.checked_sub(first) != Some(1) {
            return Ok(Capture::Unavailable);
        }
        let Some(literal) = self.spans.get(first).copied() else {
            return Ok(Capture::Unavailable);
        };
        if literal.file() != span.file() || literal.end_byte() > span.end_byte() {
            return Ok(Capture::Unavailable);
        }
        let source = text(literal)?;
        self.peak(source.len())?;
        let remaining = self
            .memory_limit
            .checked_sub(self.live_bytes()?)
            .ok_or(SinkError::AccountingOverflow)?;
        let (module, owned) =
            rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                source,
                remaining,
                cancellation,
            )?;
        self.peak(owned)?;
        let maximum = maximum.min(rootlight_ir::MAX_TYPESCRIPT_MODULE_SPECIFIER_BYTES);
        Ok(match module {
            Some(module) if module.len() <= maximum => {
                Capture::Available(TypeScriptModuleImport { literal, module })
            }
            Some(_) => Capture::ResourceLimit,
            None => Capture::Unavailable,
        })
    }

    pub(super) fn envelope(
        &mut self,
        provenance: FactId,
        source: SourceRef,
        import: TypeScriptModuleImport,
    ) -> Result<(ExtensionEnvelope, usize), AdapterError> {
        // JSON escaping and the constructor's identity buffer coexist with the
        // decoded value. Model their bounded capacities before constructing either.
        let payload = add(512, multiply(import.module.len(), 6)?)?;
        let identity = add(2048, multiply(payload, 6)?)?;
        let temporary = add(
            import.module.capacity(),
            multiply(add(payload, identity)?, 4)?,
        )?;
        self.peak(temporary)?;
        let envelope = rootlight_ir::new_typescript_module_import_envelope(
            source.repository(),
            source.generation(),
            provenance,
            source,
            &import,
        )
        .map_err(|_| super::provider_failure("typescript-module-import-evidence"))?;
        let retained = add(
            size_of::<ExtensionEnvelope>() + 128,
            add(
                add(envelope.payload.capacity(), envelope.namespace.capacity())?,
                add(
                    envelope.version.capacity(),
                    multiply(
                        envelope.evidence.derivation.capacity(),
                        size_of::<FactRef>(),
                    )?,
                )?,
            )?,
        )?;
        self.peak(add(import.module.capacity(), retained)?)?;
        Ok((envelope, retained))
    }

    pub(super) fn retain(&mut self, bytes: usize) -> Result<(), AdapterError> {
        self.peak(bytes)?;
        self.retained_bytes = add(self.retained_bytes, bytes)?;
        Ok(())
    }
}

fn source_field(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "typescript.import_source.signature"
}

pub(super) fn is_import(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Import
        && fact.syntax_kind().as_str() == "typescript.native_import.import"
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_ids::FileId;
    use std::collections::BTreeMap;

    fn captured(source: &str) -> Vec<SyntaxFact> {
        let file = FileId::from_bytes([3; 20]);
        let start = source.find('\'').unwrap();
        let end = source.rfind('\'').unwrap() + 1;
        vec![
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Import,
                SourceSpan::new(file, 0, u64::try_from(source.len()).unwrap()).unwrap(),
                0,
                SyntaxKindLabel::new("typescript.native_import.import").unwrap(),
            ),
            SyntaxFact::new(
                2,
                Some(1),
                SyntaxFactKind::Signature,
                SourceSpan::new(
                    file,
                    u64::try_from(start).unwrap(),
                    u64::try_from(end).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.import_source.signature").unwrap(),
            ),
        ]
    }

    fn collect_source(
        source: &str,
        facts: &[SyntaxFact],
        maximum: usize,
    ) -> BTreeMap<u64, Capture> {
        let mut fields = Fields::new(facts, 0, usize::MAX, &mut 0, &Cancellation::new()).unwrap();
        facts
            .iter()
            .filter(|fact| is_import(fact))
            .map(|fact| {
                let capture = fields
                    .capture(
                        fact,
                        |span| {
                            Ok(&source[usize::try_from(span.start_byte()).unwrap()
                                ..usize::try_from(span.end_byte()).unwrap()])
                        },
                        maximum,
                        &Cancellation::new(),
                    )
                    .unwrap();
                (fact.local_id(), capture)
            })
            .collect()
    }

    #[test]
    fn native_import_source_fields_decode_escapes_without_moving_spans() {
        let source = "import {value} from './\\u0065vents';";
        let facts = captured(source);
        let imports = collect_source(source, &facts, 4096);
        let Capture::Available(import) = imports.get(&1).unwrap() else {
            panic!("literal required");
        };
        assert_eq!(import.module, "./events");
        assert_eq!(import.literal, facts[1].span());
    }

    #[test]
    fn native_imports_reject_duplicate_missing_malformed_and_oversized_fields() {
        let source = "import {value} from './events';";
        let mut facts = captured(source);
        assert!(matches!(
            collect_source(source, &facts[..1], 4096).get(&1),
            Some(Capture::Unavailable)
        ));
        let field = &facts[1];
        facts.push(SyntaxFact::new(
            3,
            Some(1),
            SyntaxFactKind::Signature,
            field.span(),
            0,
            SyntaxKindLabel::new("typescript.import_source.signature").unwrap(),
        ));
        assert!(matches!(
            collect_source(source, &facts, 4096).get(&1),
            Some(Capture::Unavailable)
        ));
        let facts = captured(source);
        assert!(matches!(
            collect_source(source, &facts, 4).get(&1),
            Some(Capture::ResourceLimit)
        ));
        let malformed = "import {value} from './\\uD800';";
        assert!(matches!(
            collect_source(malformed, &captured(malformed), 4096).get(&1),
            Some(Capture::Unavailable)
        ));
    }

    #[test]
    fn import_field_index_refuses_before_growth_when_parse_fills_allowance() {
        let unit = "import {value} from './events';\n";
        let file = FileId::from_bytes([3; 20]);
        let mut facts = Vec::new();
        for index in 0..128 {
            let start = index * unit.len();
            let import_id = u64::try_from(index * 2 + 1).unwrap();
            facts.push(SyntaxFact::new(
                import_id,
                None,
                SyntaxFactKind::Import,
                SourceSpan::new(
                    file,
                    u64::try_from(start).unwrap(),
                    u64::try_from(start + unit.len()).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.native_import.import").unwrap(),
            ));
            let literal_start = start + unit.find('\'').unwrap();
            let literal_end = start + unit.rfind('\'').unwrap() + 1;
            facts.push(SyntaxFact::new(
                import_id + 1,
                Some(import_id),
                SyntaxFactKind::Signature,
                SourceSpan::new(
                    file,
                    u64::try_from(literal_start).unwrap(),
                    u64::try_from(literal_end).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.import_source.signature").unwrap(),
            ));
        }
        let parser_owned = 1024 * 1024;
        assert!(
            matches!(Fields::new(&facts, parser_owned, parser_owned, &mut 0, &Cancellation::new()),
            Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::ReportedMemoryBytes, observed, limit }))
                if observed > limit && limit == parser_owned)
        );
        let fields = Fields::new(
            &facts,
            parser_owned,
            parser_owned + 128 * size_of::<SourceSpan>(),
            &mut 0,
            &Cancellation::new(),
        )
        .unwrap();
        assert_eq!(fields.spans.len(), 128);
        assert_eq!(
            fields.modeled_peak,
            parser_owned + fields.spans.capacity() * size_of::<SourceSpan>()
        );
    }

    #[test]
    fn decoder_workspace_is_admitted_before_claim_growth() {
        let source = format!("import {{value}} from '{}';", "x".repeat(256));
        let facts = captured(&source);
        let literal = &source[source.find('\'').unwrap()..source.rfind('\'').unwrap() + 1];
        let span_bytes = size_of::<SourceSpan>();
        let mut fields = Fields::new(
            &facts,
            0,
            span_bytes + literal.len() - 1,
            &mut 0,
            &Cancellation::new(),
        )
        .unwrap();
        assert!(matches!(
            fields.capture(&facts[0], |_| Ok(literal), 4096, &Cancellation::new()),
            Err(AdapterError::Sink(SinkError::StreamLimit {
                resource: ResourceKind::ReportedMemoryBytes,
                ..
            }))
        ));
        assert_eq!(fields.modeled_peak, span_bytes);
    }

    #[test]
    fn decoded_value_limit_excludes_quotes_and_escape_syntax() {
        for value in ["x".repeat(4096), "\\u0078".repeat(4096)] {
            let source = format!("import {{value}} from '{value}';");
            let captures = collect_source(&source, &captured(&source), 4096);
            let Some(Capture::Available(import)) = captures.get(&1) else {
                panic!("bounded decoded value required");
            };
            assert_eq!(import.module, "x".repeat(4096));
        }
        let source = format!("import {{value}} from '{}';", "x".repeat(4097));
        assert!(matches!(
            collect_source(&source, &captured(&source), 4096).get(&1),
            Some(Capture::ResourceLimit)
        ));
    }

    fn field_facts(count: usize) -> Vec<SyntaxFact> {
        let file = FileId::from_bytes([3; 20]);
        (0..count)
            .map(|index| {
                SyntaxFact::new(
                    u64::try_from(index + 1).unwrap(),
                    None,
                    SyntaxFactKind::Signature,
                    SourceSpan::new(
                        file,
                        u64::try_from(index).unwrap(),
                        u64::try_from(index + 1).unwrap(),
                    )
                    .unwrap(),
                    0,
                    SyntaxKindLabel::new("typescript.import_source.signature").unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn sort_scratch_boundary_matches_runtime_and_single_vector_allowance() {
        for count in [1, 128, 256, 257] {
            let scratch = if count <= 256 { 0 } else { count };
            assert_eq!(crate::runtime::sort_scratch_capacity(count), scratch);
            let facts = field_facts(count);
            let base = 1024;
            let allowance = base + (count + scratch) * size_of::<SourceSpan>();
            let mut setup_peak = 0;
            let fields = Fields::new(
                &facts,
                base,
                allowance,
                &mut setup_peak,
                &Cancellation::new(),
            )
            .unwrap();
            assert_eq!(fields.spans.len(), count);
            assert_eq!(fields.modeled_peak, allowance);
            assert_eq!(setup_peak, allowance);
        }
    }

    #[test]
    fn refused_sort_setup_preserves_admitted_first_vector_peak() {
        let facts = field_facts(257);
        let base = 1024;
        let allowance = base + 257 * size_of::<SourceSpan>();
        let mut admitted_setup_peak = 0;
        let fields = match Fields::new(
            &facts,
            base,
            allowance,
            &mut admitted_setup_peak,
            &Cancellation::new(),
        ) {
            Ok(fields) => Some(fields),
            Err(AdapterError::Sink(SinkError::StreamLimit {
                resource: ResourceKind::ReportedMemoryBytes,
                observed,
                limit,
            })) => {
                assert_eq!(limit, allowance);
                assert_eq!(observed, base + 514 * size_of::<SourceSpan>());
                None
            }
            Err(error) => panic!("unexpected setup error: {error:?}"),
        };
        assert!(fields.is_none());
        let reported_peak =
            admitted_setup_peak.max(fields.as_ref().map_or(0, |fields| fields.modeled_peak));
        assert_eq!(reported_peak, allowance);
    }
}
