//! Reusable, policy-bound access to the isolated TypeScript compiler capture.
//!
//! A source-empty template binds installed tools and explicit programs. Captures
//! supply current source snapshots without granting effective-build authority.

use std::{path::Path, time::Duration};

use rootlight_adapter_sdk::GenerationBoundSnapshot;
use rootlight_cancel::{Cancellation, Cancelled};
use rootlight_ids::{ContentHash, FileIdentity, GenerationId, RepositoryId, derive_file};
use rootlight_sandbox::{AdapterSandboxLimits, AdapterToolBundle};
use rootlight_vfs::RelativePath;

use crate::{
    AdapterHostError, IsolatedTypeScriptProgram, TypeScriptProgramExecutionError,
    execute_isolated_typescript_program,
    typescript_program::{TypeScriptProgramError, TypeScriptProgramRequest},
    typescript_program_process::{
        MAX_WALL_TIME, VueCompilerApproval, execute_isolated_typescript_program_with_vue_approval,
        node_heap_policy, validate_tool_layout,
    },
};

/// Reviewed host pins for one Vue compiler-capable project source chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VueCompilerAuthority {
    entry: VueCompilerSourcePin,
    runtime_installer: VueCompilerSourcePin,
    compiler: VueCompilerSourcePin,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VueCompilerSourcePin {
    path: String,
    content_hash: ContentHash,
}

impl VueCompilerAuthority {
    fn pins(&self) -> [&VueCompilerSourcePin; 3] {
        [&self.entry, &self.runtime_installer, &self.compiler]
    }

    fn validate(&self) -> Result<(), TypeScriptProgramError> {
        let pins = self.pins();
        for (index, pin) in pins.iter().enumerate() {
            let path = pin.path.as_str();
            if path.contains(':')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| part.ends_with(['.', ' ']))
            {
                return Err(TypeScriptProgramError::Path);
            }
            let canonical =
                RelativePath::parse(Path::new(path)).map_err(|_| TypeScriptProgramError::Path)?;
            if canonical.as_str() != path
                || pins[..index]
                    .iter()
                    .any(|previous| previous.path.eq_ignore_ascii_case(path))
            {
                return Err(TypeScriptProgramError::Path);
            }
        }
        Ok(())
    }

    fn matching_sources<'a, 'source>(
        &self,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &'a [GenerationBoundSnapshot<'source>],
        cancellation: &Cancellation,
    ) -> Result<Option<[&'a GenerationBoundSnapshot<'source>; 3]>, Cancelled> {
        let pins = self.pins();
        let mut matched = [None; 3];
        for source in sources {
            cancellation.check()?;
            let Some(index) = pins
                .iter()
                .position(|pin| pin.path == source.path().as_str())
            else {
                continue;
            };
            let current = source.source_ref();
            let file = derive_file(FileIdentity {
                repository,
                path_identity: source.path().identity_bytes(),
            })
            .id();
            if matched[index].is_some()
                || current.repository() != repository
                || current.generation() != generation
                || current.span().file() != file
                || current.content_hash() != pins[index].content_hash
            {
                return Ok(None);
            }
            matched[index] = Some(source);
        }
        Ok(match matched {
            [Some(entry), Some(runtime), Some(compiler)] => Some([entry, runtime, compiler]),
            _ => None,
        })
    }

    fn bind_identity(&self, identity: &mut blake3::Hasher) -> Result<(), AdapterHostError> {
        identity.update(b"rootlight-typescript-vue-compiler-host-authority/1\0");
        for pin in self.pins() {
            let length = u64::try_from(pin.path.len()).map_err(|_| AdapterHostError::Limit)?;
            identity.update(&length.to_le_bytes());
            identity.update(pin.path.as_bytes());
            identity.update(pin.content_hash.as_bytes());
        }
        Ok(())
    }
}

/// Fixed tools, programs and resource policy for repeatable compiler captures.
///
/// Hosts must authorize installed tools independently of analyzed requests. This
/// provider binds their integrity and the declared compiler scope; it neither
/// selects repository builds nor certifies resolver context or removes gaps.
#[derive(Debug, Clone)]
pub struct IsolatedTypeScriptProgramProvider {
    bundle: AdapterToolBundle,
    template: TypeScriptProgramRequest,
    vue_compiler_authority: Option<VueCompilerAuthority>,
    limits: AdapterSandboxLimits,
    wall_time: Duration,
    identity: ContentHash,
}

impl IsolatedTypeScriptProgramProvider {
    /// Validates a source-empty template and binds the exact compiler policy.
    ///
    /// The template's fixed valid request ID participates in provider identity.
    /// Each capture may use a different correlation ID and current sources.
    /// Its compiler, profiles, libraries, package context, schema and wire limits
    /// must remain exact. Hosts authorize the reviewed virtual package context
    /// through the same pinned template that binds the compiler profile.
    /// Tools are authenticated against their declared pins during native staging;
    /// construction performs no source-file access or process launch.
    ///
    /// # Errors
    /// Returns malformed-template, tool-layout, resource or cancellation errors.
    pub fn new(
        bundle: AdapterToolBundle,
        template: TypeScriptProgramRequest,
        limits: AdapterSandboxLimits,
        wall_time: Duration,
        cancellation: &Cancellation,
    ) -> Result<Self, TypeScriptProgramExecutionError> {
        Self::new_with_vue_compiler_authority(
            bundle,
            template,
            limits,
            wall_time,
            None,
            cancellation,
        )
    }

    /// Binds a separately reviewed Vue compiler pin set from private host configuration.
    ///
    /// The compiler request template and worker packet retain their existing
    /// schema. The optional host authorization participates in executor identity.
    ///
    /// # Errors
    /// Returns malformed policy, template, tool-layout, resource or cancellation errors.
    pub fn new_with_vue_compiler_authority(
        bundle: AdapterToolBundle,
        template: TypeScriptProgramRequest,
        limits: AdapterSandboxLimits,
        wall_time: Duration,
        vue_compiler_authority: Option<VueCompilerAuthority>,
        cancellation: &Cancellation,
    ) -> Result<Self, TypeScriptProgramExecutionError> {
        cancellation.check().map_err(AdapterHostError::from)?;
        if let Some(authority) = &vue_compiler_authority {
            authority.validate()?;
        }
        if wall_time.is_zero() || wall_time > MAX_WALL_TIME {
            return Err(AdapterHostError::Limit.into());
        }
        let encoded = template.encode_template(cancellation)?;
        let fingerprint = bundle.fingerprint();
        if template.bundle_digest() != blake3::Hash::from(fingerprint).to_hex().as_str() {
            return Err(TypeScriptProgramExecutionError::ToolBundle);
        }
        validate_tool_layout(&bundle, &template, cancellation)?;
        let mut identity = blake3::Hasher::new();
        identity.update(b"rootlight-isolated-typescript-program-provider/1\0");
        identity.update(&fingerprint);
        identity.update(
            &u64::try_from(encoded.len())
                .map_err(|_| AdapterHostError::Limit)?
                .to_le_bytes(),
        );
        for chunk in encoded.chunks(64 * 1024) {
            cancellation.check().map_err(AdapterHostError::from)?;
            identity.update(chunk);
        }
        identity.update(
            &u64::try_from(limits.memory_limit_bytes())
                .map_err(|_| AdapterHostError::Limit)?
                .to_le_bytes(),
        );
        identity.update(&limits.cpu_limit_100ns_ticks().to_le_bytes());
        identity.update(&limits.cpu_limit_seconds().to_le_bytes());
        identity.update(&wall_time.as_secs().to_le_bytes());
        identity.update(&wall_time.subsec_nanos().to_le_bytes());
        if let Some(policy) = node_heap_policy(&template)
            && let Some(mebibytes) = policy.old_space_limit_mib(limits)
        {
            identity.update(policy.identity_domain());
            identity.update(
                &u64::try_from(mebibytes)
                    .map_err(|_| AdapterHostError::Limit)?
                    .to_le_bytes(),
            );
        }
        cancellation.check().map_err(AdapterHostError::from)?;
        if let Some(authority) = &vue_compiler_authority {
            authority.bind_identity(&mut identity)?;
        }
        Ok(Self {
            bundle,
            template,
            vue_compiler_authority,
            limits,
            wall_time,
            identity: ContentHash::from_bytes(*identity.finalize().as_bytes()),
        })
    }

    /// Returns the canonical template, tool and resource-policy identity.
    #[must_use]
    pub const fn identity(&self) -> ContentHash {
        self.identity
    }

    /// Returns the source-empty declared program template.
    #[must_use]
    pub const fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    /// Matches the reviewed pins against a current immutable project source inventory.
    ///
    /// The caller must supply the snapshots owned by its bound repository and
    /// generation. Package and compiler-library request data carry no VFS
    /// source authority. A match identifies the declared inputs only.
    ///
    /// # Errors
    /// Returns cancellation without admitting unverified source inputs.
    pub fn matching_vue_compiler_authority(
        &self,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<Option<&VueCompilerAuthority>, Cancelled> {
        cancellation.check()?;
        let Some(authority) = &self.vue_compiler_authority else {
            return Ok(None);
        };
        Ok(authority
            .matching_sources(repository, generation, sources, cancellation)?
            .map(|_| authority))
    }

    /// Captures current source data under this provider's exact fixed policy.
    ///
    /// Only the request ID and current sources may differ from the template.
    /// The existing process runner enforces all native sandbox controls and
    /// validates correlated output before returning compiler-only observations.
    ///
    /// # Errors
    /// Returns policy substitution, invalid source, isolation, resource, process,
    /// compiler-output or cancellation failures without changing resolver gaps.
    pub fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
        self.validate_capture_request(request, cancellation)?;
        execute_isolated_typescript_program(
            self.bundle.clone(),
            request,
            self.limits,
            self.wall_time,
            cancellation,
        )
    }

    /// Captures a program with its current rooted immutable source inventory.
    ///
    /// Reviewed physical Vue pins grant opt-in only for exact request bytes.
    /// A missing match keeps the ordinary compiler capture mode.
    ///
    /// # Errors
    /// Returns policy, immutable input, process, or compiler response failures.
    pub fn capture_with_project_snapshots(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        snapshots: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<IsolatedTypeScriptProgram, TypeScriptProgramExecutionError> {
        self.validate_capture_request(request, cancellation)?;
        let approval =
            self.vue_compiler_approval(request, repository, generation, snapshots, cancellation)?;
        execute_isolated_typescript_program_with_vue_approval(
            self.bundle.clone(),
            request,
            self.limits,
            self.wall_time,
            approval.as_ref(),
            cancellation,
        )
    }

    fn vue_compiler_approval(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        snapshots: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<Option<VueCompilerApproval>, TypeScriptProgramExecutionError> {
        let Some(authority) = &self.vue_compiler_authority else {
            return Ok(None);
        };
        let Some(current) = authority
            .matching_sources(repository, generation, snapshots, cancellation)
            .map_err(AdapterHostError::from)?
        else {
            return Ok(None);
        };
        Ok(
            VueCompilerApproval::from_snapshots(request, current, self.identity, cancellation)
                .map_err(AdapterHostError::from)?,
        )
    }

    fn validate_capture_request(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<(), TypeScriptProgramExecutionError> {
        request.validate(cancellation)?;
        if request.schema != self.template.schema
            || request.compiler != self.template.compiler
            || request.profiles != self.template.profiles
            || request.libraries != self.template.libraries
            || request.package_context != self.template.package_context
            || request.lookup_encoding != self.template.lookup_encoding
            || request.limits != self.template.limits
        {
            return Err(TypeScriptProgramError::Identity.into());
        }
        cancellation.check().map_err(AdapterHostError::from)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;
    use rootlight_ids::content_hash;
    use rootlight_sandbox::{
        AdapterExecutableDigest, AdapterToolMember, AdapterToolMemberRole as Role,
    };

    fn fixture() -> (AdapterToolBundle, TypeScriptProgramRequest) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let driver = crate::typescript_program_driver_source();
        let declarations = "declare const captured: string;";
        let members = [
            (
                Role::NodeExecutable,
                "node.exe",
                "unopened-node",
                1,
                [1; 32],
            ),
            (
                Role::Driver,
                "driver.cjs",
                "typescript-program-driver.cjs",
                u64::try_from(driver.len()).unwrap(),
                *content_hash(driver).as_bytes(),
            ),
            (
                Role::Compiler,
                "compiler/lib/typescript.js",
                "unopened-compiler",
                1,
                [2; 32],
            ),
            (
                Role::Declaration,
                "compiler/lib/lib.d.ts",
                "unopened-lib",
                u64::try_from(declarations.len()).unwrap(),
                *content_hash(declarations.as_bytes()).as_bytes(),
            ),
        ]
        .into_iter()
        .map(|(role, name, path, bytes, digest)| {
            AdapterToolMember::new(
                role,
                name.to_owned(),
                root.join(path),
                bytes,
                AdapterExecutableDigest::from_bytes(digest),
            )
            .unwrap()
        })
        .collect();
        let bundle = AdapterToolBundle::new(members, &Cancellation::new()).unwrap();
        let template = serde_json::from_value(serde_json::json!({
            "schema":"rootlight.typescript_program_request/1", "request_id":"provider-template",
            "compiler":{"version":"4.9.5","bundle_digest":blake3::Hash::from(bundle.fingerprint()).to_hex().as_str()},
            "profiles":[{"id":"check","config_path":"tsconfig.json","options_overrides":{}}],
            "sources":[], "libraries":[{"path":"lib/lib.d.ts","text":declarations,"content_hash":content_hash(declarations.as_bytes()).to_string()}],
            "limits":{"max_lookups":64,"max_output_bytes":4096,"max_program_files":32,"max_programs":1}
        })).unwrap();
        (bundle, template)
    }

    fn resources() -> AdapterSandboxLimits {
        AdapterSandboxLimits::new(1024 * 1024, Duration::from_millis(500)).unwrap()
    }

    fn provider() -> IsolatedTypeScriptProgramProvider {
        let (bundle, template) = fixture();
        IsolatedTypeScriptProgramProvider::new(
            bundle,
            template,
            resources(),
            Duration::from_secs(2),
            &Cancellation::new(),
        )
        .unwrap()
    }

    fn captured_request(provider: &IsolatedTypeScriptProgramProvider) -> TypeScriptProgramRequest {
        let mut request = provider.request_template().clone();
        request.request_id = "current-capture".to_owned();
        request
            .sources
            .push(crate::typescript_program::TypeScriptProgramSource {
                path: "tsconfig.json".to_owned(),
                text: "{}".to_owned(),
                file_id: "current-config".to_owned(),
                content_hash: content_hash(b"{}").to_string(),
            });
        request
    }

    #[test]
    fn provider_identity_binds_canonical_template_and_resource_policy_without_source_io() {
        let expected = provider();
        assert_eq!(expected.identity(), provider().identity());
        assert!(expected.request_template().sources.is_empty());
        let (bundle, template) = fixture();
        let more_memory =
            AdapterSandboxLimits::new(2 * 1024 * 1024, Duration::from_millis(500)).unwrap();
        for (limits, wall) in [
            (more_memory, Duration::from_secs(2)),
            (
                AdapterSandboxLimits::new(1024 * 1024, Duration::from_millis(501)).unwrap(),
                Duration::from_secs(2),
            ),
            (resources(), Duration::from_millis(2001)),
        ] {
            let changed = IsolatedTypeScriptProgramProvider::new(
                bundle.clone(),
                template.clone(),
                limits,
                wall,
                &Cancellation::new(),
            )
            .unwrap();
            assert_ne!(expected.identity(), changed.identity());
        }
        let mut changed = template;
        changed.profiles[0]
            .options_overrides
            .insert("strict".to_owned(), serde_json::json!(true));
        assert_ne!(
            expected.identity(),
            IsolatedTypeScriptProgramProvider::new(
                bundle,
                changed,
                resources(),
                Duration::from_secs(2),
                &Cancellation::new()
            )
            .unwrap()
            .identity()
        );
    }

    #[test]
    fn provider_accepts_current_sources_and_ids_but_refuses_policy_substitution_before_spawn() {
        let provider = provider();
        let request = captured_request(&provider);
        provider
            .validate_capture_request(&request, &Cancellation::new())
            .unwrap();
        let mut changed_source = request.clone();
        changed_source.request_id = "next-capture".to_owned();
        changed_source.sources[0].text = "{\"compilerOptions\":{\"strict\":true}}".to_owned();
        changed_source.sources[0].content_hash =
            content_hash(changed_source.sources[0].text.as_bytes()).to_string();
        provider
            .validate_capture_request(&changed_source, &Cancellation::new())
            .unwrap();
        let mut changes = [request.clone(), request.clone(), request.clone(), request];
        changes[0].compiler.bundle_digest = "0".repeat(64);
        changes[1].profiles[0]
            .options_overrides
            .insert("strict".to_owned(), serde_json::json!(true));
        changes[2].libraries[0].text.push(' ');
        changes[3].limits.max_lookups += 1;
        for changed in changes {
            assert!(matches!(
                provider.capture(&changed, &Cancellation::new()),
                Err(TypeScriptProgramExecutionError::Program(
                    TypeScriptProgramError::Identity
                ))
            ));
        }
    }

    #[test]
    fn provider_binds_package_context_to_template_identity_and_refuses_substitution() {
        let cancellation = Cancellation::new();
        let original = provider();
        let (bundle, template) = fixture();
        let mut context_template = serde_json::to_value(template).unwrap();
        context_template["package_context"] = serde_json::json!({
            "schema": "rootlight.typescript_package_context/1",
            "directories": [],
            "absent": [{"path": "/node_modules", "kind": "directory"}],
            "files": [],
        });
        let reviewed = IsolatedTypeScriptProgramProvider::new(
            bundle,
            serde_json::from_value(context_template).unwrap(),
            resources(),
            Duration::from_secs(2),
            &cancellation,
        )
        .unwrap();
        assert_ne!(original.identity(), reviewed.identity());
        let admitted = captured_request(&reviewed);
        reviewed
            .validate_capture_request(&admitted, &cancellation)
            .unwrap();
        let missing = captured_request(&original);
        for (provider, request) in [(&reviewed, &missing), (&original, &admitted)] {
            assert!(matches!(
                provider.validate_capture_request(request, &cancellation),
                Err(TypeScriptProgramExecutionError::Program(
                    TypeScriptProgramError::Identity
                ))
            ));
        }
        let mut substituted = serde_json::to_value(&admitted).unwrap();
        substituted["package_context"]["absent"][0]["path"] =
            serde_json::json!("/__rootlight_project__/node_modules");
        let substituted = serde_json::from_value(substituted).unwrap();
        assert!(matches!(
            reviewed.validate_capture_request(&substituted, &cancellation),
            Err(TypeScriptProgramExecutionError::Program(
                TypeScriptProgramError::Identity
            ))
        ));
    }

    #[test]
    fn provider_binds_lookup_encoding_to_template_identity() {
        let cancellation = Cancellation::new();
        let literal = provider();
        let (bundle, mut template) = fixture();
        template.lookup_encoding =
            Some(serde_json::from_value(serde_json::json!("interned")).unwrap());
        let interned = IsolatedTypeScriptProgramProvider::new(
            bundle,
            template,
            resources(),
            Duration::from_secs(2),
            &cancellation,
        )
        .unwrap();
        assert_ne!(literal.identity(), interned.identity());
        let request = captured_request(&interned);
        interned
            .validate_capture_request(&request, &cancellation)
            .unwrap();
        for (provider, request) in [(&literal, request), (&interned, captured_request(&literal))] {
            assert!(matches!(
                provider.validate_capture_request(&request, &cancellation),
                Err(TypeScriptProgramExecutionError::Program(
                    TypeScriptProgramError::Identity
                ))
            ));
        }
    }

    #[test]
    fn provider_constructor_refuses_sources_bad_driver_and_invalid_resources() {
        let (bundle, template) = fixture();
        let current = captured_request(&provider());
        assert!(
            IsolatedTypeScriptProgramProvider::new(
                bundle.clone(),
                current,
                resources(),
                Duration::from_secs(2),
                &Cancellation::new()
            )
            .is_err()
        );
        for wall in [Duration::ZERO, MAX_WALL_TIME + Duration::from_nanos(1)] {
            assert!(
                IsolatedTypeScriptProgramProvider::new(
                    bundle.clone(),
                    template.clone(),
                    resources(),
                    wall,
                    &Cancellation::new()
                )
                .is_err()
            );
        }
        let mut substituted = template.clone();
        substituted.libraries[0].text.push(' ');
        assert!(matches!(
            IsolatedTypeScriptProgramProvider::new(
                bundle.clone(),
                substituted,
                resources(),
                Duration::from_secs(2),
                &Cancellation::new()
            ),
            Err(TypeScriptProgramExecutionError::ToolBundle)
        ));
        let bad_members = bundle
            .members()
            .iter()
            .map(|member| {
                AdapterToolMember::new(
                    member.role(),
                    member.name().to_owned(),
                    member.source().to_owned(),
                    member.declared_bytes(),
                    if member.role() == Role::Driver {
                        AdapterExecutableDigest::from_bytes([9; 32])
                    } else {
                        member.digest()
                    },
                )
                .unwrap()
            })
            .collect();
        let bad_bundle = AdapterToolBundle::new(bad_members, &Cancellation::new()).unwrap();
        let mut bad_template = template;
        bad_template.compiler.bundle_digest = blake3::Hash::from(bad_bundle.fingerprint())
            .to_hex()
            .to_string();
        assert!(matches!(
            IsolatedTypeScriptProgramProvider::new(
                bad_bundle,
                bad_template,
                resources(),
                Duration::from_secs(2),
                &Cancellation::new()
            ),
            Err(TypeScriptProgramExecutionError::ToolBundle)
        ));
    }

    #[test]
    fn provider_construction_and_capture_preserve_cancellation() {
        let provider = provider();
        let cancellation = Cancellation::new();
        cancellation.cancel(CancellationReason::Shutdown);
        assert!(
            matches!(provider.capture(&captured_request(&provider), &cancellation),
            Err(TypeScriptProgramExecutionError::Program(TypeScriptProgramError::Cancelled(cancelled)))
                if cancelled.reason() == CancellationReason::Shutdown)
        );
        let (bundle, template) = fixture();
        assert!(matches!(
            IsolatedTypeScriptProgramProvider::new(
                bundle,
                template,
                resources(),
                Duration::from_secs(2),
                &cancellation
            ),
            Err(TypeScriptProgramExecutionError::Host(
                AdapterHostError::Cancelled(_)
            ))
        ));
    }

    #[test]
    fn vue_compiler_authority_matches_only_current_physical_project_snapshots() {
        use crate::typescript_program::TypeScriptProgramSource;
        use rootlight_ir::{SourceRef, SourceSpan};
        use rootlight_vfs::SourceSnapshot;

        let members = [
            ("src/entry.ts", b"entry".as_slice()),
            ("src/install.ts", b"runtime installer".as_slice()),
            ("src/compiler.ts", b"compiler".as_slice()),
        ];
        let pin = |(path, body): (&str, &[u8])| serde_json::json!({"path": path, "content_hash": content_hash(body)});
        let authority: VueCompilerAuthority = serde_json::from_value(serde_json::json!({
            "entry": pin(members[0]),
            "runtime_installer": pin(members[1]),
            "compiler": pin(members[2]),
        }))
        .unwrap();
        let (bundle, template) = fixture();
        let cancellation = Cancellation::new();
        let configure = |authority| {
            IsolatedTypeScriptProgramProvider::new_with_vue_compiler_authority(
                bundle.clone(),
                template.clone(),
                resources(),
                Duration::from_secs(2),
                authority,
                &cancellation,
            )
            .unwrap()
        };
        let stock = configure(None);
        let selected = configure(Some(authority.clone()));
        assert_ne!(selected.identity(), stock.identity());
        let mut reordered = authority.clone();
        std::mem::swap(&mut reordered.entry, &mut reordered.compiler);
        assert_ne!(configure(Some(reordered)).identity(), selected.identity());
        assert_eq!(
            selected
                .request_template()
                .encode_template(&cancellation)
                .unwrap(),
            stock
                .request_template()
                .encode_template(&cancellation)
                .unwrap(),
        );
        let request = captured_request(&stock);
        selected
            .validate_capture_request(&request, &cancellation)
            .unwrap();
        assert_eq!(
            request.encode(&cancellation).unwrap(),
            captured_request(&selected).encode(&cancellation).unwrap()
        );

        let repo = RepositoryId::from_bytes([3; 16]);
        let other = RepositoryId::from_bytes([4; 16]);
        let generation = GenerationId::from_bytes([5; 20]);
        let other_generation = GenerationId::from_bytes([6; 20]);
        let snapshot = |repo, path, bytes: &[u8]| {
            let path = RelativePath::parse(Path::new(path)).unwrap();
            let file = derive_file(FileIdentity {
                repository: repo,
                path_identity: path.identity_bytes(),
            })
            .id();
            SourceSnapshot::from_persisted(repo, path, file, content_hash(bytes), bytes.to_vec())
                .unwrap()
        };
        fn bound(
            source: &SourceSnapshot,
            repository: RepositoryId,
            generation: GenerationId,
        ) -> GenerationBoundSnapshot<'_> {
            let reference = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(
                    source.file(),
                    0,
                    u64::try_from(source.content().len()).unwrap(),
                )
                .unwrap(),
                source.content_hash(),
                None,
            );
            GenerationBoundSnapshot::new(source, &reference).unwrap()
        }
        let retained = members.map(|(path, bytes)| snapshot(repo, path, bytes));
        let current = retained
            .each_ref()
            .map(|source| bound(source, repo, generation));
        let match_source = |sources: &[GenerationBoundSnapshot<'_>]| {
            selected
                .matching_vue_compiler_authority(repo, generation, sources, &cancellation)
                .unwrap()
        };
        assert_eq!(match_source(&current), Some(&authority));
        assert!(match_source(&current[..2]).is_none());
        assert!(
            stock
                .matching_vue_compiler_authority(repo, generation, &current, &cancellation)
                .unwrap()
                .is_none()
        );
        assert!(
            match_source(&[
                current[0].clone(),
                current[1].clone(),
                current[2].clone(),
                current[2].clone()
            ])
            .is_none()
        );

        let edited = snapshot(repo, members[2].0, b"changed bytes");
        let wrong_origin = snapshot(other, members[2].0, members[2].1);
        for replacement in [
            bound(&edited, repo, generation),
            bound(&wrong_origin, other, generation),
            bound(&wrong_origin, repo, generation),
            bound(&retained[2], repo, other_generation),
        ] {
            assert!(match_source(&[current[0].clone(), current[1].clone(), replacement]).is_none());
        }
        selected
            .validate_capture_request(&request, &cancellation)
            .unwrap();

        let mut bound_request = request.clone();
        bound_request
            .sources
            .extend(current.iter().map(|snapshot| TypeScriptProgramSource {
                path: snapshot.path().as_str().to_owned(),
                text: std::str::from_utf8(snapshot.bytes()).unwrap().to_owned(),
                file_id: snapshot.source_ref().span().file().to_string(),
                content_hash: snapshot.source_ref().content_hash().to_string(),
            }));
        selected
            .validate_capture_request(&bound_request, &cancellation)
            .unwrap();
        let approval = |request: &TypeScriptProgramRequest,
                        snapshots: &[GenerationBoundSnapshot<'_>]| {
            selected
                .vue_compiler_approval(request, repo, generation, snapshots, &cancellation)
                .unwrap()
        };
        assert!(approval(&bound_request, &current).is_some());
        assert!(approval(&bound_request, &current[..2]).is_none());
        assert!(
            stock
                .vue_compiler_approval(&bound_request, repo, generation, &current, &cancellation)
                .unwrap()
                .is_none()
        );
        let unchanged = bound_request.encode(&cancellation).unwrap();
        for mutate in [
            |source: &mut TypeScriptProgramSource| source.file_id = "other-file".to_owned(),
            |source: &mut TypeScriptProgramSource| source.content_hash = "other-hash".to_owned(),
            |source: &mut TypeScriptProgramSource| source.text = "runtime installar".to_owned(),
            |source: &mut TypeScriptProgramSource| source.text.push('\r'),
        ] {
            let mut changed = bound_request.clone();
            mutate(
                changed
                    .sources
                    .iter_mut()
                    .find(|source| source.path == members[1].0)
                    .unwrap(),
            );
            selected
                .validate_capture_request(&changed, &cancellation)
                .unwrap();
            assert!(approval(&changed, &current).is_none());
        }
        assert!(
            approval(
                &bound_request,
                &[
                    current[0].clone(),
                    current[1].clone(),
                    bound(&wrong_origin, repo, generation)
                ]
            )
            .is_none()
        );
        assert_eq!(bound_request.encode(&cancellation).unwrap(), unchanged);

        let cancelled = Cancellation::new();
        cancelled.cancel(CancellationReason::ClientRequest);
        assert!(
            selected
                .matching_vue_compiler_authority(repo, generation, &current, &cancelled)
                .is_err()
        );
    }

    // Reconstruct the previous byte contract so uncapped policy compatibility is explicit.
    fn uncapped_provider_identity_hasher(
        bundle: &AdapterToolBundle,
        template: &TypeScriptProgramRequest,
        limits: AdapterSandboxLimits,
        wall: Duration,
    ) -> blake3::Hasher {
        let encoded = template.encode_template(&Cancellation::new()).unwrap();
        let mut identity = blake3::Hasher::new();
        identity.update(b"rootlight-isolated-typescript-program-provider/1\0");
        identity.update(&bundle.fingerprint());
        identity.update(&u64::try_from(encoded.len()).unwrap().to_le_bytes());
        identity.update(&encoded);
        identity.update(
            &u64::try_from(limits.memory_limit_bytes())
                .unwrap()
                .to_le_bytes(),
        );
        identity.update(&limits.cpu_limit_100ns_ticks().to_le_bytes());
        identity.update(&limits.cpu_limit_seconds().to_le_bytes());
        identity.update(&wall.as_secs().to_le_bytes());
        identity.update(&wall.subsec_nanos().to_le_bytes());
        identity
    }

    #[test]
    fn provider_identity_preserves_uncapped_bytes_and_binds_effective_node_heap() {
        let (bundle, template) = fixture();
        let wall = Duration::from_secs(2);
        for encoding in [
            None,
            Some(crate::typescript_program::TypeScriptProgramLookupEncoding::Interned),
        ] {
            for (memory, cap) in [
                (1, None),
                (1024 * 1024, None),
                (2 * 1024 * 1024, Some(1_u64)),
                (1024 * 1024 * 1024, Some(768)),
                (2 * 1024 * 1024 * 1024, Some(1536)),
            ] {
                let limits = AdapterSandboxLimits::new(memory, Duration::from_millis(500)).unwrap();
                let mut selected = template.clone();
                selected.lookup_encoding = encoding;
                let provider = IsolatedTypeScriptProgramProvider::new(
                    bundle.clone(),
                    selected.clone(),
                    limits,
                    wall,
                    &Cancellation::new(),
                )
                .unwrap();
                let old = uncapped_provider_identity_hasher(&bundle, &selected, limits, wall);
                let old_identity = ContentHash::from_bytes(*old.finalize().as_bytes());
                let mut expected = old;
                if encoding.is_some()
                    && let Some(cap) = cap
                {
                    expected.update(b"rootlight.adapter-node-heap/1\0");
                    expected.update(&cap.to_le_bytes());
                    assert_ne!(provider.identity(), old_identity);
                } else {
                    assert_eq!(provider.identity(), old_identity);
                }
                assert_eq!(
                    provider.identity(),
                    ContentHash::from_bytes(*expected.finalize().as_bytes())
                );
            }
        }
    }
}
