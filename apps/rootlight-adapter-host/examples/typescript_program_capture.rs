//! Explicit compiler-prerequisite diagnostics for captured program inputs.
//! The manifest is host-reviewed tool policy, never data from an analyzed repository.

use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    time::Duration,
};

use rootlight_adapter_host::{
    execute_isolated_typescript_program_observed, typescript_program::TypeScriptProgramRequest,
};
use rootlight_cancel::Cancellation;
use rootlight_sandbox::{
    AdapterExecutableDigest, AdapterSandboxLimits, AdapterToolBundle, AdapterToolMember,
    AdapterToolMemberRole,
};
use serde::Deserialize;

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

fn bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut raw = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(limit)? + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > limit {
        return Err("diagnostic input limit exceeded".into());
    }
    Ok(raw)
}

fn digest(value: &str) -> Result<AdapterExecutableDigest, Box<dyn std::error::Error>> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid tool identity".into());
    }
    let mut bytes = [0_u8; 32];
    for (index, selected) in bytes.iter_mut().enumerate() {
        *selected = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(AdapterExecutableDigest::from_bytes(bytes))
}

fn bundle(manifest: &Manifest) -> Result<AdapterToolBundle, Box<dyn std::error::Error>> {
    if manifest.schema != "rootlight.typescript_program_toolchain/1"
        || manifest.members.len() > 1024
    {
        return Err("unsupported compiler toolchain manifest".into());
    }
    let mut members = Vec::new();
    for member in &manifest.members {
        let role = match member.role.as_str() {
            "node_executable" => AdapterToolMemberRole::NodeExecutable,
            "driver" => AdapterToolMemberRole::Driver,
            "compiler" => AdapterToolMemberRole::Compiler,
            "declaration" => AdapterToolMemberRole::Declaration,
            _ => return Err("unsupported compiler tool role".into()),
        };
        members.push(AdapterToolMember::new(
            role,
            member.name.clone(),
            member.source.clone(),
            member.bytes,
            digest(&member.blake3)?,
        )?);
    }
    Ok(AdapterToolBundle::new(members, &Cancellation::new())?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.len() == 2 && arguments[0] == "--identity" {
        let mut stream = std::fs::File::open(&arguments[1])?;
        let mut hasher = blake3::Hasher::new();
        let mut bytes = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            bytes = bytes
                .checked_add(u64::try_from(count)?)
                .filter(|n| *n <= 512 * 1024 * 1024)
                .ok_or("tool identity input limit exceeded")?;
            hasher.update(&buffer[..count]);
        }
        let hash = hasher.finalize();
        println!(
            "{}",
            serde_json::json!({"bytes":bytes,"blake3":hash.to_hex().as_str(),
            "content_hash":rootlight_ids::ContentHash::from_bytes(*hash.as_bytes()).to_string(),
            "authorization_granted":false})
        );
        return Ok(());
    }
    if arguments.len() == 2 && arguments[0] == "--bundle-identity" {
        let manifest: Manifest =
            serde_json::from_slice(&bounded(Path::new(&arguments[1]), 1024 * 1024)?)?;
        let bundle = bundle(&manifest)?;
        println!(
            "{}",
            serde_json::json!({"bundle_blake3":blake3::Hash::from(bundle.fingerprint()).to_hex().as_str(),"authorization_granted":false})
        );
        return Ok(());
    }
    if arguments.len() != 3 && arguments.len() != 4 {
        return Err("expected reviewed-tool-manifest request output, --identity file, or --bundle-identity manifest".into());
    }
    let manifest: Manifest =
        serde_json::from_slice(&bounded(Path::new(&arguments[0]), 1024 * 1024)?)?;
    let bundle = bundle(&manifest)?;
    let cancellation = Cancellation::new();
    let request: TypeScriptProgramRequest =
        serde_json::from_slice(&bounded(Path::new(&arguments[1]), 64 * 1024 * 1024)?)?;
    let mut observation = arguments
        .get(3)
        .map(|path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
        })
        .transpose()?;
    let capture = execute_isolated_typescript_program_observed(
        bundle,
        &request,
        AdapterSandboxLimits::new(
            manifest.memory_bytes,
            Duration::from_millis(manifest.cpu_ms),
        )?,
        Duration::from_millis(manifest.wall_ms),
        &cancellation,
        |bytes| match observation.as_mut() {
            Some(file) => file.write_all(bytes),
            None => Ok(()),
        },
    )?;
    let output = serde_json::json!({"schema":"rootlight.isolated_typescript_program_diagnostic/1",
        "capture":capture.capture(),"all_required_controls_enforced":capture.isolation().permits_deep_adapter(),
        "bundle_blake3":blake3::Hash::from(capture.bundle_digest()).to_hex().as_str(),
        "executable_blake3":blake3::Hash::from(capture.executable_digest().as_bytes()).to_hex().as_str(),
        "whole_language_qualified":false,"build_context_qualified":false});
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(&arguments[2]))?;
    serde_json::to_writer(&mut file, &output)?;
    Ok(())
}
