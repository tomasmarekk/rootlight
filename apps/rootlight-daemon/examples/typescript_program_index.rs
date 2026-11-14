//! Exercises compiler capture through normal durable service indexing.
//!
//! The tool manifest is explicit host policy. Repository files remain inert
//! snapshot data, and retained compiler packets do not certify build context.

use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use rootlight_adapter_host::{
    AdapterExecutableDigest, AdapterSandboxLimits, AdapterToolBundle, AdapterToolMember,
    AdapterToolMemberRole, IsolatedTypeScriptProgramProvider,
    typescript_program::{TypeScriptProgramRequest, decode_typescript_program_result},
};
use rootlight_ids::{ContentHash, GenerationId, RepositoryId, content_hash};
use rootlight_ir::{TypeScriptProgramCaptureKind, decode_typescript_program_capture_packet};
use rootlight_runtime::RuntimePaths;
use rootlight_service::{
    Cancellation, FirstSliceService, FirstSliceTypeScriptProgramError,
    FirstSliceTypeScriptProgramProvider,
};
use serde::Deserialize;

type DiagnosticResult<T> = Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    members: Vec<Member>,
    memory_bytes: usize,
    cpu_ms: u64,
    wall_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    role: String,
    name: String,
    source: PathBuf,
    bytes: u64,
    blake3: String,
}

fn bounded(path: &Path, limit: usize) -> DiagnosticResult<Vec<u8>> {
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take(u64::try_from(limit)? + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > limit {
        return Err("diagnostic input exceeds its byte bound".into());
    }
    Ok(raw)
}

fn digest(value: &str) -> DiagnosticResult<AdapterExecutableDigest> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid reviewed tool digest".into());
    }
    let mut bytes = [0_u8; 32];
    for (index, selected) in bytes.iter_mut().enumerate() {
        *selected = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(AdapterExecutableDigest::from_bytes(bytes))
}

fn bundle(manifest: &Manifest, cancellation: &Cancellation) -> DiagnosticResult<AdapterToolBundle> {
    if manifest.schema != "rootlight.typescript_program_toolchain/1"
        || manifest.members.len() > 1024
    {
        return Err("unsupported reviewed tool manifest".into());
    }
    let mut members = Vec::new();
    for member in &manifest.members {
        cancellation.check()?;
        let role = match member.role.as_str() {
            "node_executable" => AdapterToolMemberRole::NodeExecutable,
            "driver" => AdapterToolMemberRole::Driver,
            "compiler" => AdapterToolMemberRole::Compiler,
            "declaration" => AdapterToolMemberRole::Declaration,
            _ => return Err("unsupported reviewed tool role".into()),
        };
        members.push(AdapterToolMember::new(
            role,
            member.name.clone(),
            member.source.clone(),
            member.bytes,
            digest(&member.blake3)?,
        )?);
    }
    Ok(AdapterToolBundle::new(members, cancellation)?)
}

struct Exchange {
    request: Vec<u8>,
    response: Vec<u8>,
}

struct ServiceProvider {
    isolated: IsolatedTypeScriptProgramProvider,
    calls: AtomicUsize,
    last_exchange: Mutex<Option<Exchange>>,
}

fn unavailable(cancellation: &Cancellation) -> FirstSliceTypeScriptProgramError {
    match cancellation.check() {
        Err(error) => FirstSliceTypeScriptProgramError::Cancelled(error),
        Ok(()) => FirstSliceTypeScriptProgramError::Unavailable,
    }
}

impl FirstSliceTypeScriptProgramProvider for ServiceProvider {
    fn identity(&self) -> ContentHash {
        self.isolated.identity()
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        self.isolated.request_template()
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let capture = self
            .isolated
            .capture(request, cancellation)
            .map_err(|_| unavailable(cancellation))?;
        let response =
            serde_json::to_vec(capture.capture()).map_err(|_| unavailable(cancellation))?;
        let encoded = request
            .encode(cancellation)
            .map_err(|_| unavailable(cancellation))?;
        *self
            .last_exchange
            .lock()
            .map_err(|_| unavailable(cancellation))? = Some(Exchange {
            request: encoded,
            response: response.clone(),
        });
        Ok(response)
    }
}

#[derive(PartialEq, Eq)]
struct StoredPackets {
    request: Vec<u8>,
    response: Vec<u8>,
    files: usize,
    calls: usize,
    gaps: usize,
    build_context_gaps: usize,
    programs: usize,
    compiler_module_proofs: usize,
    selected_program_imports: usize,
}

fn stored_packets(
    service: &FirstSliceService,
    repository: RepositoryId,
    generation: GenerationId,
    bundle_digest: ContentHash,
    cancellation: &Cancellation,
) -> DiagnosticResult<StoredPackets> {
    service.inspect_generation(
        repository,
        Some(generation),
        cancellation,
        |snapshot| -> DiagnosticResult<_> {
            let document = snapshot.document();
            let mut producers = document.provenance.iter().filter(|record| {
                record.rule.as_deref() == Some("typescript.compiler-program-capture/1")
            });
            let producer = producers
                .next()
                .ok_or("stored compiler capture provenance is absent")?;
            if producers.next().is_some() || producer.binary_digest != bundle_digest {
                return Err(
                    "stored compiler provider provenance is ambiguous or substituted".into(),
                );
            }
            let configured = producer.build_context.digest();
            if producer.producer.configuration_hash() != configured {
                return Err(
                    "stored compiler configuration identity differs from its provenance".into(),
                );
            }
            let request = decode_typescript_program_capture_packet(
                &document.extensions,
                TypeScriptProgramCaptureKind::Request,
                configured,
            )?;
            let response = decode_typescript_program_capture_packet(
                &document.extensions,
                TypeScriptProgramCaptureKind::Response,
                configured,
            )?;
            let typed_request: TypeScriptProgramRequest = serde_json::from_slice(&request)?;
            let capture =
                decode_typescript_program_result(&typed_request, &response, cancellation)?;
            let selected_producers = document
                .provenance
                .iter()
                .filter(|record| {
                    record.rule.as_deref()
                        == Some("typescript-compiler-module-v1.host-selected-programs")
                })
                .map(|record| record.id)
                .collect::<std::collections::BTreeSet<_>>();
            Ok(StoredPackets {
                request,
                response,
                files: document.files.len(),
                calls: document
                    .relations
                    .iter()
                    .filter(|relation| relation.predicate == rootlight_ir::RelationPredicate::Calls)
                    .count(),
                gaps: document.skipped_regions.len(),
                build_context_gaps: document
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail == "typescript-module-import-build-context-unverified")
                    .count(),
                programs: capture.programs.len(),
                compiler_module_proofs: document
                    .extensions
                    .iter()
                    .filter(|envelope| {
                        envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
                    })
                    .count(),
                selected_program_imports: document
                    .occurrences
                    .iter()
                    .filter(|occurrence| {
                        occurrence.role == rootlight_ir::OccurrenceRole::ImportUse
                            && selected_producers.contains(&occurrence.provenance)
                            && matches!(
                                occurrence.target,
                                rootlight_ir::OccurrenceTarget::Resolved { .. }
                            )
                    })
                    .count(),
            })
        },
    )?
}

fn fresh_target(path: &Path) -> DiagnosticResult<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = absolute
        .file_name()
        .ok_or("fresh output must name a child path")?;
    let parent = absolute
        .parent()
        .ok_or("fresh output has no parent")?
        .canonicalize()?;
    Ok(parent.join(name))
}

fn main() -> DiagnosticResult<()> {
    // Unoptimized service frames exceed the Windows executable's default stack.
    // Keep the diagnostic's worker stack explicit instead of changing process RAM policy.
    std::thread::Builder::new()
        .name("typescript-program-index".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| run().map_err(|error| error.to_string()))?
        .join()
        .map_err(|_| "compiler index worker panicked")?
        .map_err(Into::into)
}

fn run() -> DiagnosticResult<()> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.len() != 5 {
        return Err("expected reviewed-tool-manifest.json source-empty-template.json repository fresh-state-dir fresh-result.json".into());
    }
    let manifest: Manifest =
        serde_json::from_slice(&bounded(Path::new(&arguments[0]), 1024 * 1024)?)?;
    let template: TypeScriptProgramRequest =
        serde_json::from_slice(&bounded(Path::new(&arguments[1]), 16 * 1024 * 1024)?)?;
    let cancellation = Cancellation::new();
    let bundle = bundle(&manifest, &cancellation)?;
    let isolated = IsolatedTypeScriptProgramProvider::new(
        bundle,
        template,
        AdapterSandboxLimits::new(
            manifest.memory_bytes,
            Duration::from_millis(manifest.cpu_ms),
        )?,
        Duration::from_millis(manifest.wall_ms),
        &cancellation,
    )?;
    let provider = Arc::new(ServiceProvider {
        isolated,
        calls: AtomicUsize::new(0),
        last_exchange: Mutex::new(None),
    });
    let bundle_digest =
        ContentHash::from_bytes(digest(provider.request_template().bundle_digest())?.as_bytes());
    let repository = Path::new(&arguments[2]).canonicalize()?;
    if !repository.is_dir() {
        return Err("repository must be a directory".into());
    }
    let state = fresh_target(Path::new(&arguments[3]))?;
    let result = fresh_target(Path::new(&arguments[4]))?;
    if state.starts_with(&repository) || result.starts_with(&repository) || state == result {
        return Err("diagnostic outputs must be separate from analyzed sources".into());
    }
    // Both operations refuse existing targets; no caller-owned index is opened.
    fs::create_dir(&state)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(result)?;
    let paths = RuntimePaths::new(state.join("state"), state.join("runtime"))?;
    paths.prepare_owner()?;
    let mut service = FirstSliceService::new_durable(2, paths.state_dir(), &cancellation)?;
    service.configure_typescript_program_provider(Some(provider.clone()), &cancellation)?;
    let phase = Instant::now();
    let fresh = service.index_repository(&repository, &cancellation)?;
    let fresh_seconds = phase.elapsed().as_secs_f64();
    let phase = Instant::now();
    let before = stored_packets(
        &service,
        fresh.repository,
        fresh.generation,
        bundle_digest,
        &cancellation,
    )?;
    let fresh_read_seconds = phase.elapsed().as_secs_f64();
    let fresh_calls = provider.calls.load(Ordering::SeqCst);
    if fresh_calls != 1 {
        return Err("expected exactly one compiler capture during fresh indexing".into());
    }
    {
        let exchange = provider
            .last_exchange
            .lock()
            .map_err(|_| "capture observation lock is poisoned")?;
        let exchange = exchange
            .as_ref()
            .ok_or("compiler capture observation is absent")?;
        if before.request != exchange.request || before.response != exchange.response {
            return Err("stored compiler packets differ from actual provider exchange".into());
        }
    }
    if u64::try_from(before.files)? != fresh.indexed_files {
        return Err("stored file count differs from receipt".into());
    }
    let phase = Instant::now();
    let noop = service.index_repository(&repository, &cancellation)?;
    let noop_seconds = phase.elapsed().as_secs_f64();
    let noop_calls = provider.calls.load(Ordering::SeqCst);
    if noop.generation != fresh.generation || noop_calls != fresh_calls {
        return Err("unchanged indexing reran the compiler or changed generation".into());
    }
    drop(service);
    let phase = Instant::now();
    let mut reopened = FirstSliceService::new_durable(2, paths.state_dir(), &cancellation)?;
    reopened.configure_typescript_program_provider(Some(provider.clone()), &cancellation)?;
    if reopened.active_generation_for(fresh.repository) != Some(fresh.generation) {
        return Err("reopen did not restore the active indexed generation".into());
    }
    let reopen_seconds = phase.elapsed().as_secs_f64();
    let phase = Instant::now();
    let restored = stored_packets(
        &reopened,
        fresh.repository,
        fresh.generation,
        bundle_digest,
        &cancellation,
    )?;
    let restored_read_seconds = phase.elapsed().as_secs_f64();
    let reopen_calls = provider.calls.load(Ordering::SeqCst);
    if restored != before || reopen_calls != fresh_calls {
        return Err("reopened compiler packets/facts changed or compiler was rerun".into());
    }
    let result = serde_json::json!({
        "schema":"rootlight.typescript_program_normal_index_diagnostic/1", "complete":true,
        "provider_identity":provider.identity(), "repository":fresh.repository,
        "fresh_generation":fresh.generation, "noop_generation":noop.generation,
        "reopened_generation":fresh.generation, "indexed_files":fresh.indexed_files,
        "provider_calls":{"fresh":fresh_calls,"after_noop":noop_calls,"after_reopen":reopen_calls},
        "compiler_programs":before.programs, "calls_relations":before.calls, "gaps":before.gaps,
        "import_build_context_gaps":before.build_context_gaps,
        "compiler_module_proofs":before.compiler_module_proofs,
        "selected_program_imports":before.selected_program_imports,
        "phase_seconds":{"fresh_index":fresh_seconds,"fresh_full_graph_read":fresh_read_seconds,
            "noop_index":noop_seconds,"durable_reopen":reopen_seconds,"restored_full_graph_read":restored_read_seconds},
        "stored_request":{"bytes":before.request.len(),"content_hash":content_hash(&before.request)},
        "stored_response":{"bytes":before.response.len(),"content_hash":content_hash(&before.response)},
        "stored_packets_match_actual_exchange":true, "stored_packets_unchanged_after_reopen":true,
        "scope":"compiler_program_only", "build_context_qualified":false, "whole_language_qualified":false
    });
    serde_json::to_writer(&mut output, &result)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(())
}
