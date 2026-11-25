//! Resolve a native Markdown destination to a physical sibling document.
//! Heading IDs and URL processing belong to the renderer and stay unselected.

use super::*;

type Sibling<'a> = (&'static str, &'a [String], ContentHash, u64);

#[derive(Default)]
pub(super) struct Documents<'a>(BTreeMap<Sibling<'a>, Option<SymbolId>>);

impl<'a> Documents<'a> {
    pub(super) fn index(
        &mut self,
        entity: &EntityRecord,
        files: &BTreeMap<FileId, &'a FileRecord>,
        provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    ) {
        let Some(ContainerRef::File(id)) = entity.container else {
            return;
        };
        let Some(file) = files.get(&id).copied() else {
            return;
        };
        if file.language != "markdown"
            || entity.kind != EntityKind::Module
            || entity.language != file.language
            || entity.canonical_name != file.path
            || entity.provenance != file.provenance
            || entity.evidence.source.is_none()
            || entity.evidence.source != file.evidence.source
            || !native_file(file, provenance)
        {
            return;
        }
        let Some(locator) = &file.path_locator else {
            return;
        };
        let Some((component, directory)) = locator.components().split_last() else {
            return;
        };
        let name = file.path.rsplit('/').next().unwrap_or_default();
        if !plain_component(name) || !component_matches(name, component, locator.encoding()) {
            return;
        }
        // Only native, complete file modules participate. Nested fenced modules
        // can have the same canonical name as the containing Markdown file.
        for literal in [name.to_owned(), format!("./{name}")] {
            let Ok(length) = u64::try_from(literal.len()) else {
                continue;
            };
            let key = (
                locator.encoding().as_str(),
                directory,
                content_hash(literal.as_bytes()),
                length,
            );
            self.0
                .entry(key)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(entity.id));
        }
    }

    pub(super) fn target(
        &self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
    ) -> Option<SymbolId> {
        if occurrence.role != OccurrenceRole::Reference
            || occurrence.syntax_kind != "markdown.link_destination.reference"
            || occurrence.target
                != (OccurrenceTarget::Unresolved {
                    text_hash: occurrence.syntactic_text_hash,
                })
            || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
        {
            return None;
        }
        let file = index.files.get(&occurrence.file)?;
        if file.language != "markdown"
            || file.provenance != occurrence.provenance
            || !native_file(file, &index.provenance)
            || occurrence.source.span().file() != file.id
            || occurrence.source.content_hash() != file.content_hash
            || occurrence.source.repository() != file.repository
            || occurrence.source.generation() != file.generation
        {
            return None;
        }
        let locator = file.path_locator.as_ref()?;
        let (_, directory) = locator.components().split_last()?;
        let span = occurrence.source.span();
        self.0
            .get(&(
                locator.encoding().as_str(),
                directory,
                occurrence.syntactic_text_hash,
                span.end_byte().checked_sub(span.start_byte())?,
            ))
            .copied()
            .flatten()
    }
}

fn native_file(file: &FileRecord, provenance: &BTreeMap<FactId, &ProvenanceRecord>) -> bool {
    file.evidence.source.as_ref().is_some_and(|source| {
        source.repository() == file.repository
            && source.generation() == file.generation
            && source.span().file() == file.id
            && source.content_hash() == file.content_hash
            && source.span().start_byte() == 0
            && source.span().end_byte() == file.byte_length
    }) && provenance.get(&file.provenance).is_some_and(|record| {
        record.producer_kind == ProducerKind::Parser && record.language == file.language
    })
}

fn plain_component(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn component_matches(
    name: &str,
    component: &str,
    encoding: rootlight_ir::FilePathLocatorEncoding,
) -> bool {
    use rootlight_ir::FilePathLocatorEncoding::{UnixBytesV1, WindowsWideV1};
    let width = match encoding {
        UnixBytesV1 => 2,
        WindowsWideV1 => 4,
        _ => return false,
    };
    component.len() == name.len().saturating_mul(width)
        && name
            .bytes()
            .zip(component.as_bytes().chunks_exact(width))
            .all(|(c, bytes)| {
                let digits = b"0123456789abcdef";
                bytes[0] == digits[usize::from(c >> 4)]
                    && bytes[1] == digits[usize::from(c & 15)]
                    && (width == 2 || &bytes[2..] == b"00")
            })
}

pub(super) fn decision(
    occurrence: &OccurrenceRecord,
    symbol: SymbolId,
) -> Result<ResolutionDecision, ResolutionError> {
    let score = confidence(950)?;
    Ok(ResolutionDecision {
        occurrence: occurrence.id,
        outcome: ResolutionOutcome::Resolved {
            symbol,
            confidence: score,
        },
        explanation: ResolutionExplanation {
            rule: ResolutionRule::MarkdownSiblingDocument,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: vec![CandidateExplanation {
                symbol,
                score,
                positive_signals: vec![
                    ResolutionSignal::NativeRelativeModule,
                    ResolutionSignal::CompatibleKind,
                ],
                penalties: Vec::new(),
            }],
            rejected_candidates: Vec::new(),
            rejected_total: 0,
            completeness_assumptions: vec![
                CompletenessAssumption::ValidatedNormalizedDocument,
                CompletenessAssumption::SingleGeneration,
                CompletenessAssumption::NoRepositoryExecution,
            ],
        },
    })
}
