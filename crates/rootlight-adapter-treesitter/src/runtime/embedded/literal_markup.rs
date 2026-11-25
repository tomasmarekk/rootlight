//! Keep guest HTML coordinates in the original TypeScript string snapshot.
//! Vue loop planning uses these coordinates only after the configured caller
//! has admitted the exact constructor template literal.

use super::vue_v_for::ScopeError;
#[cfg(test)]
use super::vue_v_for::{Definition, PlanningMode, Reference, ScopePlan, UseKind};
use super::*;

struct LiteralMarkup {
    tree: Tree,
    #[cfg(test)]
    candidates: Vec<QueryCandidate>,
    body: std::ops::Range<usize>,
}

pub(super) fn scope_result<T>(
    result: Result<Option<T>, ScopeError>,
    cancellation: &Cancellation,
) -> Result<Option<T>, AdapterError> {
    match result {
        Ok(plan) => Ok(plan),
        Err(ScopeError::WorkLimit | ScopeError::SiteLimit) => Ok(None),
        Err(ScopeError::Cancelled) => {
            cancellation.check()?;
            Err(provider_failure("vue-template-scope-cancellation"))
        }
        Err(ScopeError::Geometry | ScopeError::Allocation) => {
            Err(provider_failure("vue-template-scope-plan"))
        }
    }
}

impl TreeSitterProvider {
    /// Derives physical Vue alias geometry from an externally authorized literal.
    ///
    /// The caller establishes compiler authority. The provider checks the exact
    /// host frame and native HTML/lexical scope before returning a source plan.
    ///
    /// # Errors
    /// Returns cancellation or a native parser/resource error.
    pub fn native_vue_keyed_loop(
        &self,
        host: &ParseRequest<'_>,
        body: &SourceRef,
        cancellation: &Cancellation,
    ) -> Result<Option<NativeVueKeyedLoop>, AdapterError> {
        let Some(projected) =
            self.project_typescript_literal_html(host, body, 4096, cancellation)?
        else {
            return Ok(None);
        };
        let extraction_work = host
            .limits()
            .max_syntax_nodes()
            .min(self.config.max_syntax_nodes());
        scope_result(
            super::vue_template::keyed_loop(
                host.source().bytes(),
                projected.body,
                &projected.tree,
                extraction_work,
                32_768,
                256,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )
    }

    /// Plans local Vue loop bindings from an exact, externally authorized literal.
    ///
    /// The caller establishes compiler authority. This method confirms physical
    /// source identity, exact native HTML geometry and the supported lexical scope.
    ///
    /// # Errors
    /// Returns cancellation or a native parser/resource error.
    pub fn native_vue_template_bindings(
        &self,
        host: &ParseRequest<'_>,
        body: &SourceRef,
        cancellation: &Cancellation,
    ) -> Result<Option<NativeVueTemplateBindings>, AdapterError> {
        let Some(projected) =
            self.project_typescript_literal_html(host, body, 4096, cancellation)?
        else {
            return Ok(None);
        };
        let extraction_work = host
            .limits()
            .max_syntax_nodes()
            .min(self.config.max_syntax_nodes());
        scope_result(
            super::vue_template::bindings(
                host.source().bytes(),
                projected.body,
                &projected.tree,
                extraction_work,
                32_768,
                256,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )
    }

    /// Projects written markup and proved loop bindings from an authorized literal.
    ///
    /// Markup and expressions share one physical host/guest parse. An unsupported
    /// lexical scope can leave the written elements available.
    ///
    /// # Errors
    /// Returns cancellation or a native parser/resource error.
    pub fn native_vue_template_structure(
        &self,
        host: &ParseRequest<'_>,
        body: &SourceRef,
        cancellation: &Cancellation,
    ) -> Result<Option<NativeVueTemplateStructure>, AdapterError> {
        let Some(projected) =
            self.project_typescript_literal_html(host, body, 4096, cancellation)?
        else {
            return Ok(None);
        };
        let extraction_work = host
            .limits()
            .max_syntax_nodes()
            .min(self.config.max_syntax_nodes());
        let cancelled = || cancellation.check().is_err();
        let Some(elements) = scope_result(
            super::vue_markup::written_markup(
                &projected.tree,
                &projected.body,
                extraction_work,
                4096,
                cancelled,
            )
            .map(Some),
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let bytes = host.source().bytes();
        let loops = if bytes[projected.body.clone()]
            .windows(5)
            .any(|part| part == b"v-for")
        {
            scope_result(
                super::vue_template::bindings(
                    bytes,
                    projected.body.clone(),
                    &projected.tree,
                    extraction_work,
                    32_768,
                    256,
                    cancelled,
                ),
                cancellation,
            )?
            .map_or_else(Vec::new, |plan| plan.loops)
        } else {
            Vec::new()
        };
        Ok(Some(NativeVueTemplateStructure {
            body: projected.body,
            elements,
            loops,
        }))
    }

    #[cfg(test)]
    fn project_typescript_vue_v_for(
        &self,
        host: &ParseRequest<'_>,
        trusted_body: Option<&SourceRef>,
        remaining_facts: usize,
        scope_work: usize,
        sites: usize,
        cancellation: &Cancellation,
    ) -> Result<Option<ScopePlan>, AdapterError> {
        cancellation.check()?;
        let Some(body) = trusted_body else {
            return Ok(None);
        };
        let Some(projected) =
            self.project_typescript_literal_html(host, body, remaining_facts, cancellation)?
        else {
            return Ok(None);
        };
        let extraction_work = host
            .limits()
            .max_syntax_nodes()
            .min(self.config.max_syntax_nodes());
        scope_result(
            super::vue_template::plan_for_tree(
                host.source().bytes(),
                projected.body,
                &projected.tree,
                super::vue_template::ScopeLimits {
                    extraction_work,
                    scope_work,
                    sites: sites.min(remaining_facts),
                },
                PlanningMode::Keyed,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )
    }

    fn project_typescript_literal_html(
        &self,
        host: &ParseRequest<'_>,
        body: &SourceRef,
        remaining_facts: usize,
        cancellation: &Cancellation,
    ) -> Result<Option<LiteralMarkup>, AdapterError> {
        cancellation.check()?;
        let full = host.source().source_ref();
        if host.language().as_str() != "typescript"
            || host.encoding().as_str() != "utf-8"
            || !host.included_ranges().is_empty()
            || body.repository() != full.repository()
            || body.generation() != full.generation()
            || body.span().file() != full.span().file()
            || body.content_hash() != full.content_hash()
            || self
                .config
                .max_included_ranges()
                .min(host.limits().max_embedded_ranges())
                == 0
        {
            return Ok(None);
        }
        let fact_budget = remaining_facts.min(host.limits().syntax_stream().max_records());
        if fact_budget == 0 {
            return Ok(None);
        }
        let (Ok(start), Ok(end)) = (
            usize::try_from(body.span().start_byte()),
            usize::try_from(body.span().end_byte()),
        ) else {
            return Ok(None);
        };
        let (Some(open), Some(close)) = (start.checked_sub(1), end.checked_add(1)) else {
            return Ok(None);
        };
        let bytes = host.source().bytes();
        let Some(quoted) = bytes.get(open..close) else {
            return Ok(None);
        };
        if start >= end
            || !matches!(quoted[0], b'\'' | b'"')
            || quoted[0] != quoted[quoted.len() - 1]
        {
            return Ok(None);
        }
        for chunk in bytes[start..end].chunks(4096) {
            cancellation.check()?;
            if chunk.iter().any(|byte| matches!(byte, b'\\' | 0)) {
                return Ok(None);
            }
        }
        let source = self.native_source_view(host, cancellation)?;
        if !source.is_identity() {
            return Ok(None);
        }
        let host_parse = self.prepare_tree(
            host,
            None,
            &[],
            self.config.default_settings(),
            &source,
            cancellation,
            None,
        )?;
        let host_root = host_parse.tree.root_node();
        if !host_parse.traversal.fully_traversed
            || host_parse.traversal.primary_diagnostic.is_some()
            || host_root.has_error()
            || !host_root
                .named_descendant_for_byte_range(open, close)
                .is_some_and(|node| node.kind() == "string" && node.byte_range() == (open..close))
        {
            return Ok(None);
        }
        let remaining_nodes = host
            .limits()
            .max_syntax_nodes()
            .min(self.config.max_syntax_nodes())
            .saturating_sub(host_parse.traversal.processed_nodes);
        if remaining_nodes == 0 {
            return Ok(None);
        }
        let language =
            LanguageId::new("html").map_err(|_| provider_failure("embedded-language"))?;
        let limits = embedded_limits(host.limits(), remaining_nodes)?;
        let guest = ParseRequest::new(
            host.source().clone(),
            language.clone(),
            host.encoding().clone(),
            vec![IncludedRange::new(body.span(), language)],
            &limits,
        )?;
        let parsed = self.prepare_tree(
            &guest,
            None,
            &[],
            self.config.default_settings(),
            &source,
            cancellation,
            None,
        )?;
        let root = parsed.tree.root_node();
        if !parsed.traversal.fully_traversed
            || parsed.traversal.primary_diagnostic.is_some()
            || root.has_error()
        {
            return Ok(None);
        }
        let pack = self
            .query_packs
            .get_for_native(GrammarFamily::Html, GrammarFamily::Html, cancellation)
            .map_err(|error| error.into_adapter_error("embedded-query-pack"))?;
        let extraction = pack.extract(
            GrammarFamily::Html,
            &parsed.tree,
            source.as_bytes(),
            remaining_nodes,
            fact_budget,
            cancellation,
        )?;
        if extraction.limit.is_some() {
            return Ok(None);
        }
        let mut candidates = extraction.candidates;
        candidates
            .retain(|fact| !matches!(fact.role, StructuralRole::Root | StructuralRole::Module));
        let mut element = false;
        for fact in &candidates {
            cancellation.check()?;
            if fact.start < start || fact.end > end || fact.syntax == "html.unmatched_end_tag" {
                return Ok(None);
            }
            element |= fact.role == StructuralRole::Declaration && fact.syntax == "html.element";
        }
        Ok(element.then_some(LiteralMarkup {
            tree: parsed.tree,
            #[cfg(test)]
            candidates,
            body: start..end,
        }))
    }
}

#[test]
fn trusted_vue_body_plans_the_written_loop_owner_and_only_the_key_receiver() {
    let element = r#"<div v-for="entry in entries" :key="entry.id">{{ entry.name }}</div>"#;
    let body = format!("<main>{element}</main>");
    let text = format!("// λ😀\r\nconst view = '{body}';\r\nconst decoy = '{element}';\r\n");
    let (start, end) = body_span(&text, &body);
    let (owner_start, owner_end) = body_span(&text, element);
    let alias = text.find("entry in entries").unwrap();
    let key = text.find("entry.id").unwrap();
    with_literal(&text, 100_000, |provider, request| {
        let cancellation = Cancellation::new();
        let admitted = witness(request, start, end);
        let keyed = provider
            .native_vue_keyed_loop(request, &admitted, &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(keyed.key_receiver, key..key + 5);
        assert_eq!(
            provider
                .project_typescript_vue_v_for(
                    request,
                    Some(&admitted),
                    256,
                    1024,
                    32,
                    &cancellation
                )
                .unwrap(),
            Some(ScopePlan {
                definitions: vec![Definition {
                    token: alias..alias + 5,
                    owner: owner_start..owner_end,
                }],
                references: vec![Reference {
                    token: key..key + 5,
                    target: alias..alias + 5,
                    kind: UseKind::Key,
                }],
            })
        );
        assert!(
            provider
                .project_typescript_vue_v_for(request, None, 256, 1024, 32, &cancellation)
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn native_vue_template_binds_owned_uses_and_refuses_unknown_nested_scopes() {
    let body = r#"<main><div v-if="item.id < 3" v-for="item in rows" :key="item.id">{{item.label}}<div v-for="({item, value}, i) of item.children">{{item}} {{value}} {{i}}</div><div v-for="(1, 2) in item.invalid">{{item}}</div><em slot-scope="item">{{item}}</em>{{item.tail}}</div>{{item.outside}}</main>"#;
    let text = format!("// λ\r\nconst view = '{body}';");
    let (start, end) = body_span(&text, body);
    with_literal(&text, 100_000, |provider, request| {
        let cancellation = Cancellation::new();
        let admitted = witness(request, start, end);
        let bindings = provider
            .native_vue_template_bindings(request, &admitted, &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(bindings.body, start..end);
        let [outer, inner] = bindings.loops.as_slice() else {
            panic!("Expected exactly two supported loops");
        };
        let tree_text = |span: &std::ops::Range<usize>| &text[span.clone()];
        assert_eq!(tree_text(&outer.tag), "div");
        assert!(tree_text(&outer.opening).starts_with("<div v-if="));
        assert_eq!(
            outer.definitions.iter().map(tree_text).collect::<Vec<_>>(),
            ["item"]
        );
        assert_eq!(
            inner.definitions.iter().map(tree_text).collect::<Vec<_>>(),
            ["item", "value", "i"]
        );
        let mut contexts: Vec<_> = outer
            .references
            .iter()
            .map(|use_| {
                assert_eq!(use_.target, outer.definitions[0]);
                (use_.kind, use_.token.clone())
            })
            .collect();
        contexts.sort_by_key(|(_, token)| token.start);
        let expected = [
            (UseKind::Condition, "item.id <"),
            (UseKind::Key, "item.id\""),
            (UseKind::Interpolation, "item.label"),
            (UseKind::Collection, "item.children"),
            (UseKind::Interpolation, "item.tail"),
        ]
        .map(|(kind, expression)| {
            let start = text.find(expression).unwrap();
            (kind, start..start + 4)
        });
        assert_eq!(contexts, expected);
        assert_eq!(
            inner
                .references
                .iter()
                .map(|use_| (tree_text(&use_.token), use_.target.clone(), use_.kind))
                .collect::<Vec<_>>(),
            ["item", "value", "i"]
                .into_iter()
                .zip(&inner.definitions)
                .map(|(name, target)| (name, target.clone(), UseKind::Interpolation))
                .collect::<Vec<_>>()
        );
    });
}

#[test]
fn native_vue_admission_refuses_duplicate_scope_and_exhausted_quota() {
    let body = r#"<main><div v-for="item in rows" v-for="other in rows" :key="item.id"><em :key="item.id"></em></div></main>"#;
    let text = format!("const view = '{body}';");
    let (start, end) = body_span(&text, body);
    with_literal(&text, 100_000, |provider, request| {
        let cancellation = Cancellation::new();
        let admitted = witness(request, start, end);
        assert_eq!(
            provider
                .project_typescript_vue_v_for(
                    request,
                    Some(&admitted),
                    256,
                    1024,
                    32,
                    &cancellation
                )
                .unwrap(),
            Some(ScopePlan::default())
        );
        for (facts, work) in [(1, 1024), (256, 1)] {
            assert!(
                provider
                    .project_typescript_vue_v_for(
                        request,
                        Some(&admitted),
                        facts,
                        work,
                        32,
                        &cancellation
                    )
                    .unwrap()
                    .is_none()
            );
        }
    });
}

#[test]
fn native_vue_admission_refuses_implicit_nesting_even_when_html_recovery_is_clean() {
    let body = r#"<main><p v-for="item in rows" :key="item.id"><p></p></main>"#;
    let text = format!("const view = '{body}';");
    let (start, end) = body_span(&text, body);
    with_literal(&text, 100_000, |provider, request| {
        assert!(
            provider
                .project_typescript_vue_v_for(
                    request,
                    Some(&witness(request, start, end)),
                    256,
                    1024,
                    32,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
    });
}

#[cfg(test)]
use rootlight_adapter_sdk::{BatchThresholds, GenerationBoundSnapshot, StreamLimits};
#[cfg(test)]
use rootlight_ir::IrLimits;
#[cfg(test)]
use rootlight_vfs::{RelativePath, RepositoryRoot};

#[cfg(test)]
fn with_literal(
    text: &str,
    node_budget: usize,
    exercise: impl FnOnce(&TreeSitterProvider, &ParseRequest<'_>),
) {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::write(directory.path().join("caller.ts"), text).unwrap();
    let repository = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".parse().unwrap();
    let root = RepositoryRoot::open(repository, directory.path()).unwrap();
    let path = RelativePath::parse(std::path::Path::new("caller.ts")).unwrap();
    let snapshot = root.snapshot(&path, 1024 * 1024).unwrap();
    let source = SourceRef::new(
        repository,
        "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
            .parse()
            .unwrap(),
        SourceSpan::new(snapshot.file(), 0, u64::try_from(text.len()).unwrap()).unwrap(),
        snapshot.content_hash(),
        None,
    );
    let batch = BatchThresholds::new(128, 256 * 1024, 8, 4096).unwrap();
    let stream =
        StreamLimits::new(64, 4096, 4 * 1024 * 1024, 64, 64 * 1024, 128 * 1024, batch).unwrap();
    let limits = AnalysisLimits::new(
        1024 * 1024,
        node_budget,
        64,
        16,
        8 * 1024 * 1024,
        stream.clone(),
        stream,
        IrLimits::default(),
    )
    .unwrap();
    let config = RuntimeConfig::new(
        1024 * 1024,
        100_000,
        64,
        16,
        16,
        1,
        2 * 1024 * 1024,
        ParserSettings::new(1024).unwrap(),
    )
    .unwrap();
    let provider = TreeSitterProvider::new(config).unwrap();
    let request = ParseRequest::new(
        GenerationBoundSnapshot::new(&snapshot, &source).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::new("utf-8").unwrap(),
        vec![],
        &limits,
    )
    .unwrap();
    exercise(&provider, &request);
}

#[cfg(test)]
fn witness(request: &ParseRequest<'_>, start: usize, end: usize) -> SourceRef {
    let whole = request.source().source_ref();
    SourceRef::new(
        whole.repository(),
        whole.generation(),
        SourceSpan::new(
            whole.span().file(),
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap(),
        whole.content_hash(),
        None,
    )
}

#[cfg(test)]
fn body_span(text: &str, body: &str) -> (usize, usize) {
    let start = text.find(body).unwrap();
    (start, start + body.len())
}

#[test]
fn exact_literal_html_keeps_original_utf8_byte_spans() {
    let body = r#"<div><row v-for="item in items" :key="item.id">λ</row></div>"#;
    let text = format!("// λ😀\r\nconst root = '{body}';\r\nconst decoy = '<outside />';\r\n");
    let (start, end) = body_span(&text, body);
    with_literal(&text, 100_000, |provider, request| {
        let projected = provider
            .project_typescript_literal_html(
                request,
                &witness(request, start, end),
                256,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(projected.tree.root_node().byte_range(), start..end);
        assert!(projected.candidates.iter().all(|fact| {
            start <= fact.start
                && fact.end <= end
                && !matches!(fact.role, StructuralRole::Root | StructuralRole::Module)
        }));
        for token in ["v-for", ":key"] {
            let (lo, hi) = body_span(&text, token);
            assert_eq!(
                projected
                    .candidates
                    .iter()
                    .filter(|fact| {
                        fact.syntax == "html.attribute_name" && fact.start == lo && fact.end == hi
                    })
                    .count(),
                1
            );
        }
    });
}

#[test]
fn invalid_literal_geometry_identity_and_escaped_or_non_string_source_are_refused() {
    for (text, body) in [
        (
            r#"const x = '<div title="\\u0041">x</div>';"#,
            r#"<div title="\\u0041">x</div>"#,
        ),
        ("const x = 0; // '<div />'", "<div />"),
        ("const x = `<div />`;", "<div />"),
        ("const x = '<div></other>';", "<div></other>"),
    ] {
        let (start, end) = body_span(text, body);
        with_literal(text, 100_000, |provider, request| {
            assert!(
                provider
                    .project_typescript_literal_html(
                        request,
                        &witness(request, start, end),
                        256,
                        &Cancellation::new()
                    )
                    .unwrap()
                    .is_none()
            );
        });
    }
    let text = "const x = '<div>λ</div>';";
    let (start, end) = body_span(text, "<div>λ</div>");
    with_literal(text, 100_000, |provider, request| {
        let current = witness(request, start, end);
        let stale = SourceRef::new(
            current.repository(),
            current.generation(),
            current.span(),
            rootlight_ids::content_hash(b"unrelated text"),
            None,
        );
        for body in [
            stale,
            witness(request, start + 1, end),
            witness(request, start, end + 1),
        ] {
            assert!(
                provider
                    .project_typescript_literal_html(request, &body, 256, &Cancellation::new())
                    .unwrap()
                    .is_none()
            );
        }
    });
}

#[test]
fn literal_html_projection_discards_partial_facts_and_obeys_cancellation() {
    let text = "const x = '<div><span data-key=\"a\">é</span></div>';";
    let (start, end) = body_span(text, "<div><span data-key=\"a\">é</span></div>");
    with_literal(text, 100_000, |provider, request| {
        let body = witness(request, start, end);
        assert!(
            provider
                .project_typescript_literal_html(request, &body, 1, &Cancellation::new())
                .unwrap()
                .is_none()
        );
        let cancellation = Cancellation::new();
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(
            provider
                .project_typescript_literal_html(request, &body, 256, &cancellation)
                .is_err()
        );
    });
    with_literal(text, 1, |provider, request| {
        assert!(
            provider
                .project_typescript_literal_html(
                    request,
                    &witness(request, start, end),
                    256,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
    });
}
