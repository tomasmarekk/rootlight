//! Reusable, policy-bound access to the isolated TypeScript compiler capture.
//!
//! A source-empty template binds installed tools and explicit programs. Captures
//! supply current source snapshots without granting effective-build authority.

use std::time::Duration;

use rootlight_cancel::Cancellation;
use rootlight_ids::ContentHash;
use rootlight_sandbox::{AdapterSandboxLimits, AdapterToolBundle};

use crate::{
    AdapterHostError, IsolatedTypeScriptProgram, TypeScriptProgramExecutionError,
    execute_isolated_typescript_program,
    typescript_program::{TypeScriptProgramError, TypeScriptProgramRequest},
    typescript_program_process::{MAX_WALL_TIME, node_heap_policy, validate_tool_layout},
};

/// Fixed tools, programs and resource policy for repeatable compiler captures.
///
/// Hosts must authorize installed tools independently of analyzed requests. This
/// provider binds their integrity and the declared compiler scope; it neither
/// selects repository builds nor certifies resolver context or removes gaps.
#[derive(Debug, Clone)]
pub struct IsolatedTypeScriptProgramProvider {
    bundle: AdapterToolBundle,
    template: TypeScriptProgramRequest,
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
        cancellation.check().map_err(AdapterHostError::from)?;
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
        Ok(Self {
            bundle,
            template,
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
