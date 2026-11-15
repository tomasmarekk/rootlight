//! Source-free retained compiler packets, distinct from program/build authority.
//! Chunk envelopes rebind their outer generation and provenance while preserving
//! opaque request/response text; packet hashes are verified only after reassembly.

use rootlight_ids::{ContentHash, FactId, GenerationId, RepositoryId, content_hash, derive_fact};
use serde::{Deserialize, Serialize};

use crate::{ExtensionCriticality, ExtensionEnvelope, FactEvidence, FactRef};

/// Namespace for retained TypeScript program request/response data.
pub const TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE: &str = "rootlight.typescript_program_capture";
/// Maximum normalized UTF-8 bytes in one complete request or response packet.
pub const MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES: usize = 16 * 1024 * 1024;
/// Maximum normalized UTF-8 bytes in one retained packet chunk.
pub const MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES: usize = 128 * 1024;
/// Maximum JSON payload bytes, including worst-case escaping of a bounded chunk.
pub const MAX_TYPESCRIPT_PROGRAM_CAPTURE_PAYLOAD_BYTES: usize =
    MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES * 6 + 1024;
const MIN_NONFINAL_CHUNK_BYTES: usize = MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES - 3;
const MAX_CHUNKS: usize =
    MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES / MIN_NONFINAL_CHUNK_BYTES + 1;

/// Recorded compiler packet role; neither variant establishes build authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramCaptureKind {
    /// Immutable input supplied to the compiler provider.
    Request,
    /// Immutable response returned by the compiler provider.
    Response,
}

/// One canonical UTF-8 chunk of a retained compiler observation packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramCaptureChunk {
    /// Whether this text belongs to the request or response packet.
    pub kind: TypeScriptProgramCaptureKind,
    /// Exact configured provider identity, including its request template.
    pub provider: ContentHash,
    /// Content hash of the complete packet, checked by packet reassembly.
    pub packet_hash: ContentHash,
    /// Complete normalized UTF-8 packet length, rather than this chunk's length.
    pub packet_bytes: usize,
    /// Zero-based index in the canonical maximal-size UTF-8 chunk partition.
    pub index: usize,
    /// Nonempty normalized UTF-8 data, with no interpreted identity references.
    pub text: String,
}

/// Malformed, noncanonical, incomplete or over-budget compiler capture data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid typescript program capture")]
pub struct TypeScriptProgramCaptureError;

/// Constructs a source-free envelope for one bounded compiler observation chunk.
///
/// Partial chunks do not authenticate the complete packet hash. The caller must
/// separately validate provider provenance and any claimed compiler/program scope.
///
/// # Errors
/// Rejects provider disagreement, empty/oversized text or packet, impossible
/// indices, payload overflow, and serialization failure.
pub fn new_typescript_program_capture_envelope(
    repository: RepositoryId,
    generation: GenerationId,
    provenance: FactId,
    provider: ContentHash,
    chunk: &TypeScriptProgramCaptureChunk,
) -> Result<ExtensionEnvelope, TypeScriptProgramCaptureError> {
    let prefix = chunk
        .index
        .checked_mul(MIN_NONFINAL_CHUNK_BYTES)
        .ok_or(TypeScriptProgramCaptureError)?;
    if chunk.provider != provider
        || chunk.packet_bytes == 0
        || chunk.packet_bytes > MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES
        || chunk.index >= MAX_CHUNKS
        || prefix >= chunk.packet_bytes
        || chunk.text.is_empty()
        || chunk.text.len() > MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES
        || chunk.text.len() > chunk.packet_bytes - prefix
    {
        return Err(TypeScriptProgramCaptureError);
    }
    let payload = serde_json::to_string(chunk).map_err(|_| TypeScriptProgramCaptureError)?;
    if payload.len() > MAX_TYPESCRIPT_PROGRAM_CAPTURE_PAYLOAD_BYTES {
        return Err(TypeScriptProgramCaptureError);
    }
    let derivation = vec![FactRef::Fact(provenance)];
    let identity = serde_json::to_vec(&(
        TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE,
        "1",
        repository,
        generation,
        provenance,
        provider,
        &payload,
        &derivation,
    ))
    .map_err(|_| TypeScriptProgramCaptureError)?;
    Ok(ExtensionEnvelope {
        id: derive_fact("rootlight.typescript_program_capture/v1", &identity).id(),
        repository,
        generation,
        namespace: TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE.to_owned(),
        version: "1".to_owned(),
        criticality: ExtensionCriticality::Noncritical,
        payload,
        provenance,
        evidence: FactEvidence {
            source: None,
            derivation,
        },
    })
}

/// Decodes and authenticates one canonical compiler capture chunk envelope.
///
/// # Errors
/// Rejects unsupported namespace/version, unknown payload fields, quota failures,
/// and any mutation of identity, provenance, payload, source or derivation.
pub fn decode_typescript_program_capture_envelope(
    envelope: &ExtensionEnvelope,
) -> Result<TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureError> {
    if envelope.namespace != TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE
        || envelope.version != "1"
        || envelope.payload.len() > MAX_TYPESCRIPT_PROGRAM_CAPTURE_PAYLOAD_BYTES
    {
        return Err(TypeScriptProgramCaptureError);
    }
    let chunk: TypeScriptProgramCaptureChunk =
        serde_json::from_str(&envelope.payload).map_err(|_| TypeScriptProgramCaptureError)?;
    let expected = new_typescript_program_capture_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        chunk.provider,
        &chunk,
    )?;
    if expected != *envelope {
        return Err(TypeScriptProgramCaptureError);
    }
    Ok(chunk)
}

/// Reassembles one exact provider/role packet from retained canonical envelopes.
///
/// Other namespaces and valid provider/role packets are ignored. Selected chunks
/// must share repository, generation, provenance, hash and length. Their order in
/// the input slice is irrelevant; duplicate or missing indices are rejected. This
/// validates packet integrity, without treating its contents as build authority.
///
/// # Errors
/// Rejects malformed capture envelopes, ambiguous/incomplete selected packets,
/// noncanonical UTF-8 partitioning, length/hash mismatch and allocation failure.
pub fn decode_typescript_program_capture_packet(
    envelopes: &[ExtensionEnvelope],
    kind: TypeScriptProgramCaptureKind,
    provider: ContentHash,
) -> Result<Vec<u8>, TypeScriptProgramCaptureError> {
    decode_typescript_program_capture_packet_from_iter(envelopes, kind, provider)
}

/// Reassembles a packet from a borrowed view of canonical capture envelopes.
///
/// This applies the same validation as [`decode_typescript_program_capture_packet`]
/// without requiring unrelated envelopes or cloning their payloads. The caller
/// must supply every capture envelope in its selected source frame.
///
/// # Errors
/// Rejects the same malformed, incomplete, ambiguous or over-budget packets as
/// the slice-based decoder, including malformed envelopes of the other role.
pub fn decode_typescript_program_capture_packet_from_iter<'a>(
    envelopes: impl IntoIterator<Item = &'a ExtensionEnvelope>,
    kind: TypeScriptProgramCaptureKind,
    provider: ContentHash,
) -> Result<Vec<u8>, TypeScriptProgramCaptureError> {
    let mut chunks = Vec::new();
    chunks
        .try_reserve_exact(MAX_CHUNKS)
        .map_err(|_| TypeScriptProgramCaptureError)?;
    let mut identity = None;
    for envelope in envelopes {
        if envelope.namespace != TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE {
            continue;
        }
        let chunk = decode_typescript_program_capture_envelope(envelope)?;
        if chunk.kind != kind || chunk.provider != provider {
            continue;
        }
        let selected = (
            envelope.repository,
            envelope.generation,
            envelope.provenance,
            chunk.packet_hash,
            chunk.packet_bytes,
        );
        if identity.is_some_and(|expected| expected != selected) || chunks.len() == MAX_CHUNKS {
            return Err(TypeScriptProgramCaptureError);
        }
        identity = Some(selected);
        chunks.push(chunk);
    }
    let (_, _, _, packet_hash, packet_bytes) = identity.ok_or(TypeScriptProgramCaptureError)?;
    chunks.sort_unstable_by_key(|chunk| chunk.index);
    let mut packet = Vec::new();
    packet
        .try_reserve_exact(packet_bytes)
        .map_err(|_| TypeScriptProgramCaptureError)?;
    for (index, chunk) in chunks.iter().enumerate() {
        if chunk.index != index
            || packet
                .len()
                .checked_add(chunk.text.len())
                .is_none_or(|length| length > packet_bytes)
        {
            return Err(TypeScriptProgramCaptureError);
        }
        packet.extend_from_slice(chunk.text.as_bytes());
    }
    if packet.len() != packet_bytes || content_hash(&packet) != packet_hash {
        return Err(TypeScriptProgramCaptureError);
    }
    let text = std::str::from_utf8(&packet).map_err(|_| TypeScriptProgramCaptureError)?;
    let mut start = 0_usize;
    for chunk in chunks {
        let mut end = start
            .saturating_add(MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES)
            .min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        if text.get(start..end) != Some(chunk.text.as_str()) {
            return Err(TypeScriptProgramCaptureError);
        }
        start = end;
    }
    if start != packet_bytes {
        return Err(TypeScriptProgramCaptureError);
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelopes(text: &str, kind: TypeScriptProgramCaptureKind) -> Vec<ExtensionEnvelope> {
        let mut result = Vec::new();
        let mut start = 0;
        let packet_hash = content_hash(text.as_bytes());
        while start < text.len() {
            let mut end = (start + MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES).min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            result.push(
                new_typescript_program_capture_envelope(
                    RepositoryId::from_bytes([1; 16]),
                    GenerationId::from_bytes([2; 20]),
                    FactId::from_bytes([3; 20]),
                    content_hash(b"configured-provider"),
                    &TypeScriptProgramCaptureChunk {
                        kind,
                        provider: content_hash(b"configured-provider"),
                        packet_hash,
                        packet_bytes: text.len(),
                        index: result.len(),
                        text: text[start..end].to_owned(),
                    },
                )
                .unwrap(),
            );
            start = end;
        }
        result
    }

    #[test]
    fn typescript_program_capture_codec_rejects_tampered_and_noncanonical_data() {
        let original = envelopes(
            "{\"request_id\":\"opaque\"}",
            TypeScriptProgramCaptureKind::Request,
        )
        .remove(0);
        let chunk = decode_typescript_program_capture_envelope(&original).unwrap();
        assert_eq!(chunk.text, "{\"request_id\":\"opaque\"}");
        assert!(original.evidence.source.is_none());
        assert_eq!(
            original.evidence.derivation,
            [FactRef::Fact(original.provenance)]
        );
        for mutate in [
            |value: &mut ExtensionEnvelope| value.id = FactId::from_bytes([8; 20]),
            |value: &mut ExtensionEnvelope| value.provenance = FactId::from_bytes([8; 20]),
            |value: &mut ExtensionEnvelope| value.generation = GenerationId::from_bytes([8; 20]),
            |value: &mut ExtensionEnvelope| value.repository = RepositoryId::from_bytes([8; 16]),
            |value: &mut ExtensionEnvelope| value.version = "2".into(),
            |value: &mut ExtensionEnvelope| value.criticality = ExtensionCriticality::Critical,
            |value: &mut ExtensionEnvelope| value.evidence.derivation.clear(),
            |value: &mut ExtensionEnvelope| value.payload.push(' '),
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(decode_typescript_program_capture_envelope(&changed).is_err());
        }
        let mut changed = original;
        let mut value: serde_json::Value = serde_json::from_str(&changed.payload).unwrap();
        value["verified"] = serde_json::Value::Bool(true);
        changed.payload = serde_json::to_string(&value).unwrap();
        assert!(decode_typescript_program_capture_envelope(&changed).is_err());
    }

    #[test]
    fn typescript_program_capture_packet_requires_contiguous_unique_authenticated_chunks() {
        let text = "x".repeat(MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES * 2);
        let provider = content_hash(b"configured-provider");
        let kind = TypeScriptProgramCaptureKind::Response;
        let original = envelopes(&text, kind);
        let mut reversed = original.clone();
        reversed.reverse();
        reversed.extend(envelopes("request", TypeScriptProgramCaptureKind::Request));
        assert_eq!(
            decode_typescript_program_capture_packet(&reversed, kind, provider).unwrap(),
            text.as_bytes()
        );
        assert!(decode_typescript_program_capture_packet(&original[..1], kind, provider).is_err());
        let mut duplicated = original.clone();
        duplicated.push(original[0].clone());
        assert!(decode_typescript_program_capture_packet(&duplicated, kind, provider).is_err());
        let mut changed = original.clone();
        let mut second = decode_typescript_program_capture_envelope(&changed[1]).unwrap();
        second.text.replace_range(..1, "y");
        changed[1] = new_typescript_program_capture_envelope(
            original[1].repository,
            original[1].generation,
            original[1].provenance,
            provider,
            &second,
        )
        .unwrap();
        assert!(decode_typescript_program_capture_packet(&changed, kind, provider).is_err());
        changed[1] = new_typescript_program_capture_envelope(
            original[1].repository,
            original[1].generation,
            FactId::from_bytes([9; 20]),
            provider,
            &decode_typescript_program_capture_envelope(&original[1]).unwrap(),
        )
        .unwrap();
        assert!(decode_typescript_program_capture_packet(&changed, kind, provider).is_err());
        assert!(
            decode_typescript_program_capture_packet(
                &original,
                TypeScriptProgramCaptureKind::Request,
                provider
            )
            .is_err()
        );
        assert!(
            decode_typescript_program_capture_packet(
                &original,
                kind,
                content_hash(b"other-provider")
            )
            .is_err()
        );
    }

    #[test]
    fn typescript_program_capture_utf8_partition_and_packet_quota_are_exact() {
        let mut text = String::from("x");
        text.push_str(&"🙂".repeat((MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES - 4) / 4));
        text.push_str("abc");
        assert_eq!(text.len(), MAX_TYPESCRIPT_PROGRAM_CAPTURE_PACKET_BYTES);
        let original = envelopes(&text, TypeScriptProgramCaptureKind::Request);
        assert_eq!(original.len(), 129);
        let provider = content_hash(b"configured-provider");
        assert_eq!(
            decode_typescript_program_capture_packet(
                &original,
                TypeScriptProgramCaptureKind::Request,
                provider
            )
            .unwrap(),
            text.as_bytes()
        );
        let mut chunk = decode_typescript_program_capture_envelope(&original[0]).unwrap();
        let make = |chunk: &TypeScriptProgramCaptureChunk| {
            new_typescript_program_capture_envelope(
                original[0].repository,
                original[0].generation,
                original[0].provenance,
                provider,
                chunk,
            )
        };
        chunk.packet_bytes += 1;
        assert!(make(&chunk).is_err());
        chunk.packet_bytes -= 1;
        chunk.text = "x".repeat(MAX_TYPESCRIPT_PROGRAM_CAPTURE_CHUNK_BYTES);
        assert!(make(&chunk).is_ok());
        chunk.text.push('x');
        assert!(make(&chunk).is_err());
        chunk.text = "x".into();
        chunk.index = 129;
        assert!(make(&chunk).is_err());
    }
    #[test]
    fn borrowed_capture_views_share_the_canonical_packet_validator() {
        let mut all = envelopes("request λ", TypeScriptProgramCaptureKind::Request);
        all.extend(envelopes(
            "response λ",
            TypeScriptProgramCaptureKind::Response,
        ));
        let provider = content_hash(b"configured-provider");
        for kind in [
            TypeScriptProgramCaptureKind::Request,
            TypeScriptProgramCaptureKind::Response,
        ] {
            let expected = decode_typescript_program_capture_packet(&all, kind, provider).unwrap();
            let actual = decode_typescript_program_capture_packet_from_iter(
                all.iter().rev(),
                kind,
                provider,
            )
            .unwrap();
            assert_eq!(actual, expected);
        }
        assert!(
            decode_typescript_program_capture_packet_from_iter(
                all.iter().chain(all.iter()),
                TypeScriptProgramCaptureKind::Request,
                provider,
            )
            .is_err()
        );
        all[1].payload.push(' ');
        assert!(
            decode_typescript_program_capture_packet_from_iter(
                all.iter(),
                TypeScriptProgramCaptureKind::Request,
                provider,
            )
            .is_err(),
            "malformed opposite-role chunks remain fatal"
        );
    }
}
