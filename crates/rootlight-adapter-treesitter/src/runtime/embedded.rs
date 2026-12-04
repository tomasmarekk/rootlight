//! Host-bound parsing of HTML/Astro script, style and server bodies.
//! Child grammars share the host's private UTF-8 view through physical requests. Their candidates
//! join the host plan before identity closure, budgeting and parent assignment.

use rootlight_adapter_sdk::AnalysisLimits;

use super::*;

pub(in crate::runtime) mod python_doctest;
mod shell;
mod workflow_shell;

const MAX_AUTHORED_BINDER_WORK: usize = 8_192;
const MAX_AUTHORED_BINDER_SITES: usize = 256;

pub(super) struct AuthoredVueEvidence {
    pub(super) candidates: Vec<QueryCandidate>,
    pub(super) corroborated: Vec<QueryCandidate>,
    pub(super) filters: Vec<QueryCandidate>,
    corroboration_work: usize,
    work: usize,
    sites: usize,
    filter_work: usize,
}

impl AuthoredVueEvidence {
    pub(super) fn new(maximum_work: usize) -> Self {
        Self {
            candidates: Vec::new(),
            corroborated: Vec::new(),
            filters: Vec::new(),
            corroboration_work: maximum_work.min(MAX_AUTHORED_BINDER_WORK),
            work: maximum_work.min(MAX_AUTHORED_BINDER_WORK),
            sites: MAX_AUTHORED_BINDER_SITES,
            filter_work: maximum_work.min(MAX_AUTHORED_BINDER_WORK),
        }
    }
}

impl TreeSitterProvider {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn extract_embedded(
        &self,
        tree: &Tree,
        request: &ParseRequest<'_>,
        source: &NativeSourceView<'_>,
        traversal: &mut TraversalReport,
        candidates: &mut Vec<QueryCandidate>,
        max_facts: Option<usize>,
        mut authored_vue: Option<&mut AuthoredVueEvidence>,
        cancellation: &Cancellation,
    ) -> Result<EmbeddedExtractionLimits, AdapterError> {
        if request.language().as_str() == "erb" {
            return self.extract_erb(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if request.language().as_str() == "cmake" && request.included_ranges().is_empty() {
            let remaining_nodes = request
                .limits()
                .max_syntax_nodes()
                .saturating_sub(traversal.processed_nodes);
            if let Some(plan) = cmake_patch_input(request, source, remaining_nodes, cancellation)? {
                require_provider_limit(
                    ResourceKind::SyntaxDepth,
                    plan.max_depth(),
                    request
                        .limits()
                        .max_syntax_depth()
                        .min(self.config.max_syntax_depth()),
                )?;
                traversal.processed_nodes = traversal
                    .processed_nodes
                    .checked_add(plan.required_candidate_count())
                    .ok_or(SinkError::AccountingOverflow)?;
                traversal.max_depth = traversal.max_depth.max(plan.max_depth());
                plan.append_candidates(candidates, cancellation)?;
                return Ok(EmbeddedExtractionLimits::default());
            }
            return self.extract_cmake_header(
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if request.language().as_str() == "perl" {
            let mut used_ranges = 0;
            return self.extract_perl_replacements(
                tree,
                request,
                source,
                request.limits(),
                traversal,
                candidates,
                max_facts,
                &mut used_ranges,
                None,
                cancellation,
            );
        }
        if request.language().as_str() == "markdown" {
            return self.extract_markdown(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if request.language().as_str() == "dockerfile" {
            return self.extract_docker_shell(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if matches!(request.language().as_str(), "json" | "jsonc")
            && shell::is_devcontainer_configuration(request.source().path().as_str())
        {
            return self.extract_devcontainer_shell(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if request.language().as_str() == "yaml"
            && workflow_shell::is_workflow(request.source().path().as_str())
        {
            return self.extract_workflow_shells(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        if request.language().as_str() == "python" && request.included_ranges().is_empty() {
            // The required syntax floor includes doctest namespaces and local bindings.
            return python_doctest::extract(
                tree,
                request,
                source,
                traversal,
                candidates,
                None,
                cancellation,
            );
        }
        if request.language().as_str() == "svelte" {
            return self.extract_svelte(
                tree,
                request,
                source,
                traversal,
                candidates,
                max_facts,
                cancellation,
            );
        }
        let astro = request.language().as_str() == "astro";
        if !astro && request.language().as_str() != "html" {
            return Ok(EmbeddedExtractionLimits::default());
        }
        // Identity extraction retains every host region before optional clipping.
        // The proof still requires complete native host and child traversals.
        let mut astro_reads = (astro
            && request.included_ranges().is_empty()
            && traversal.fully_traversed
            && !tree.root_node().has_error()
            && source.physical_bytes() == request.source().bytes().len()
            && request.source().source_ref().span().start_byte() == 0
            && usize::try_from(request.source().source_ref().span().end_byte()).ok()
                == Some(request.source().bytes().len()))
        .then(|| {
            super::astro_reads::ReadPlan::new(
                request
                    .limits()
                    .max_reported_memory_bytes()
                    .saturating_sub(source.owned_bytes()),
            )
        });
        sort_cancellable_by(candidates, cancellation, |left, right| {
            (
                left.start,
                left.end,
                left.role,
                left.syntax,
                left.native_depth,
            )
                .cmp(&(
                    right.start,
                    right.end,
                    right.role,
                    right.syntax,
                    right.native_depth,
                ))
        })?;
        dedup_query_candidates(candidates, cancellation)?;
        let mut parsed_ranges = 0usize;
        let mut covered_expression_end = 0usize;
        let mut limited = EmbeddedExtractionLimits::default();
        let host_count = candidates.len();
        for index in 0..host_count {
            cancellation.check()?;
            let candidate = candidates[index];
            if !matches!(
                candidate.syntax,
                "html.embedded_text"
                    | "astro.embedded_text"
                    | "astro.frontmatter"
                    | "astro.expression"
            ) || (!request.included_ranges().is_empty()
                && !candidate_within_included_range(&candidate, request, source)?)
            {
                continue;
            }
            let expression = candidate.syntax == "astro.expression";
            let frontmatter = candidate.syntax == "astro.frontmatter";
            if expression && candidate.start < covered_expression_end {
                if candidate.end > covered_expression_end {
                    return Err(provider_failure("expression-overlapping-ranges"));
                }
                candidates[index].syntax = "astro.expression_nested";
                continue;
            }
            let Some(body) = tree
                .root_node()
                .named_descendant_for_byte_range(candidate.start, candidate.end)
            else {
                return Err(provider_failure("embedded-host-node"));
            };
            if !(matches!(body.kind(), "raw_text" | "frontmatter_js_block")
                || expression
                    && matches!(
                        body.kind(),
                        "html_interpolation"
                            | "attribute_interpolation"
                            | "attribute_backtick_string"
                    ))
                || body.byte_range() != (candidate.start..candidate.end)
            {
                return Err(provider_failure("embedded-host-span"));
            }
            // Empty native bodies still belong to their host, but have no
            // source bytes for a child parser's nonempty included range.
            if candidate.start == candidate.end {
                continue;
            }
            let language = if expression {
                Some("typescript")
            } else if astro {
                astro_body_language(body, source.as_bytes(), cancellation)?
            } else {
                body_language(body, source.as_bytes(), cancellation)?
            };
            let Some(language) = language else {
                continue;
            };
            let template_markup = language == "html";
            let remaining_nodes = request
                .limits()
                .max_syntax_nodes()
                .saturating_sub(traversal.processed_nodes);
            if parsed_ranges
                >= request
                    .limits()
                    .max_embedded_ranges()
                    .min(self.config.max_included_ranges())
                || remaining_nodes == 0
            {
                candidates[index].syntax = if astro {
                    "astro.embedded_limit"
                } else {
                    "html.embedded_limit"
                };
                limited.context = true;
                continue;
            }
            parsed_ranges += 1;
            let limits = embedded_limits(request.limits(), remaining_nodes)?;
            let language_id =
                LanguageId::new(language).map_err(|_| provider_failure("embedded-language"))?;
            let body_source = source_ref_for_projected_span(
                request.source().source_ref(),
                source,
                candidate.start,
                candidate.end,
            )?;
            let child_request = ParseRequest::new(
                request.source().clone(),
                language_id.clone(),
                request.encoding().clone(),
                vec![IncludedRange::new(body_source.span(), language_id)],
                &limits,
            )?;
            let (family, native_family, child_tree, child_traversal) = if expression {
                let envelope = if body.kind() == "attribute_backtick_string" {
                    None
                } else {
                    let envelope = super::expression::ExpressionEnvelope::new(
                        source.as_bytes(),
                        candidate.start,
                        candidate.end,
                    )
                    .ok_or_else(|| provider_failure("expression-host-delimiters"))?;
                    if body.kind() == "attribute_interpolation"
                        && body.parent().is_some_and(|parent| {
                            parent.kind() == "attribute" && parent.named_child(0) == Some(body)
                        })
                    {
                        Some(envelope.with_attribute_spread(source.as_bytes(), cancellation)?)
                    } else if body.kind() == "html_interpolation"
                        && envelope.contains_only_comments(source.as_bytes(), cancellation)?
                    {
                        None
                    } else {
                        Some(envelope)
                    }
                };
                let mut context = NativeParseContext {
                    expression_envelope: envelope,
                    range_origin: (body.start_byte(), body.start_position()),
                    remaining_progress_checks: ParseWorkLimit::from_syntax_limits(
                        remaining_nodes,
                        limits.max_syntax_depth(),
                    )
                    .max_progress_checks,
                };
                let tree = self.parse_native_tree(
                    &child_request,
                    &language_for(GrammarFamily::JavaScript),
                    None,
                    self.config.default_settings(),
                    source,
                    Some(&mut context),
                    cancellation,
                )?;
                let report = inspect_tree(
                    &tree,
                    &child_request,
                    source,
                    remaining_nodes,
                    limits.max_syntax_depth(),
                    cancellation,
                )?;
                covered_expression_end = candidate.end;
                (
                    GrammarFamily::TypeScript,
                    GrammarFamily::JavaScript,
                    tree,
                    report,
                )
            } else {
                let child = self.prepare_tree(
                    &child_request,
                    None,
                    &[],
                    self.config.default_settings(),
                    source,
                    cancellation,
                    None,
                )?;
                (
                    child.family,
                    native_family_for_source(child.family, request.source().path().as_str()),
                    child.tree,
                    child.traversal,
                )
            };
            traversal.processed_nodes = traversal
                .processed_nodes
                .checked_add(child_traversal.processed_nodes)
                .ok_or_else(|| provider_failure("embedded-node-accounting"))?;
            traversal.max_depth = traversal.max_depth.max(child_traversal.max_depth);
            if let Some(diagnostic) = child_traversal.primary_diagnostic {
                traversal.primary_diagnostic.get_or_insert(diagnostic);
                traversal.skipped_regions = traversal
                    .skipped_regions
                    .checked_add(1)
                    .ok_or_else(|| provider_failure("embedded-coverage-accounting"))?;
                traversal.coverage = match diagnostic {
                    PrimaryDiagnostic::ErrorRecovery { .. } => CoverageStatus::Unknown,
                    _ if traversal.coverage == CoverageStatus::Unknown => CoverageStatus::Unknown,
                    _ => CoverageStatus::Bounded,
                };
                if !child_traversal.fully_traversed {
                    candidates[index].syntax = if astro {
                        "astro.embedded_limit"
                    } else {
                        "html.embedded_limit"
                    };
                    limited.context = true;
                    continue;
                }
                candidates[index].syntax = if astro {
                    "astro.embedded_parse_error"
                } else {
                    "html.embedded_parse_error"
                };
            } else {
                candidates[index].syntax = if astro {
                    "astro.embedded_parsed"
                } else {
                    match language {
                        "javascript" => "html.embedded_javascript",
                        "css" => "html.embedded_css",
                        "html" => "html.embedded_text",
                        _ => return Err(provider_failure("embedded-language")),
                    }
                };
            }
            if template_markup
                && (child_traversal.primary_diagnostic.is_some()
                    || !child_traversal.fully_traversed
                    || child_tree.root_node().has_error())
            {
                continue;
            }
            if let Some(proof) = astro_reads.as_mut()
                && child_traversal.primary_diagnostic.is_none()
                && child_traversal.fully_traversed
            {
                let remaining = request
                    .limits()
                    .max_syntax_nodes()
                    .saturating_sub(traversal.processed_nodes);
                let used = if frontmatter {
                    proof.frontmatter(
                        &child_tree,
                        (candidate.start, candidate.end),
                        source.as_bytes(),
                        remaining,
                        cancellation,
                    )?
                } else if expression {
                    proof.expression(&child_tree, source.as_bytes(), remaining, cancellation)?
                } else {
                    0
                };
                traversal.processed_nodes = traversal
                    .processed_nodes
                    .checked_add(used)
                    .ok_or(SinkError::AccountingOverflow)?;
            }
            let pack = self
                .query_packs
                .get_for_native(family, native_family, cancellation)
                .map_err(|error| error.into_adapter_error("embedded-query-pack"))?;
            let mut child_candidates = if let Some(maximum) = max_facts {
                let extraction = pack.extract(
                    family,
                    &child_tree,
                    source.as_bytes(),
                    remaining_nodes,
                    maximum.saturating_sub(candidates.len()),
                    cancellation,
                )?;
                limited.partition |= extraction.limit.is_some();
                extraction.candidates
            } else {
                pack.extract_identity(
                    family,
                    &child_tree,
                    source.as_bytes(),
                    remaining_nodes,
                    cancellation,
                )?
            };
            if template_markup {
                // The closing-tag consumer reparses the whole host, whose script body
                // remains raw text. Guest carriers cannot authenticate those pairs.
                let mut kept = 0;
                let mut has_element = false;
                let mut unmatched_end = false;
                for offset in 0..child_candidates.len() {
                    cancellation.check()?;
                    let child = child_candidates[offset];
                    // Native unmatched end tags need not make root.has_error() true.
                    if child.role == StructuralRole::Signature
                        && child.syntax == "html.unmatched_end_tag"
                    {
                        unmatched_end = true;
                        break;
                    }
                    if matches!(
                        (child.role, child.syntax),
                        (
                            StructuralRole::Declaration,
                            "html.element" | "html.attribute"
                        ) | (
                            StructuralRole::Definition,
                            "html.tag_name" | "html.attribute_name"
                        ) | (StructuralRole::StringLiteral, "html.text")
                            | (
                                StructuralRole::Comment | StructuralRole::Documentation,
                                "html.comment"
                            )
                            | (
                                StructuralRole::Signature,
                                "html.embedded_text"
                                    | "html.foreign_context"
                                    | "html.scripting_context"
                            )
                    ) {
                        has_element |= child.role == StructuralRole::Declaration
                            && child.syntax == "html.element";
                        child_candidates[kept] = child;
                        kept += 1;
                    }
                }
                child_candidates.truncate(kept);
                if unmatched_end || !has_element {
                    continue;
                }
                candidates[index].syntax = "html.embedded_template_markup";
                if !astro
                    && !limited.partition
                    && source.is_identity()
                    && request.included_ranges().is_empty()
                    && let Some(evidence) = authored_vue.as_deref_mut()
                {
                    collect_authored_binders(
                        source.as_bytes(),
                        &child_tree,
                        &mut child_candidates,
                        evidence,
                        false,
                        cancellation,
                    )?;
                    collect_authored_filters(
                        source.as_bytes(),
                        &child_tree,
                        &child_candidates,
                        evidence,
                        cancellation,
                    )?;
                }
            }
            // Server/client bodies own modules; template expressions do not.
            // Their native lexical scopes remain under the authored host owner.
            child_candidates.retain(|child| {
                child.role != StructuralRole::Root
                    && !(expression && child.role == StructuralRole::Module)
            });
            for child in &mut child_candidates {
                cancellation.check()?;
                if child.role == StructuralRole::Module {
                    child.start = candidate.start;
                    child.end = candidate.end;
                }
                if child.start < candidate.start || child.end > candidate.end {
                    return Err(provider_failure("embedded-candidate-span"));
                }
            }
            try_reserve_cancellable(
                candidates,
                child_candidates.len(),
                cancellation,
                "embedded-candidates-allocation",
            )?;
            candidates.extend(child_candidates);
        }
        if !limited.context
            && traversal.coverage == CoverageStatus::Complete
            && let Some(proof) = astro_reads
        {
            let remaining = request
                .limits()
                .max_syntax_nodes()
                .saturating_sub(traversal.processed_nodes);
            let used =
                proof.append(candidates, source.as_bytes().len(), remaining, cancellation)?;
            traversal.processed_nodes = traversal
                .processed_nodes
                .checked_add(used)
                .ok_or(SinkError::AccountingOverflow)?;
        }
        Ok(limited)
    }
}

pub(super) fn collect_authored_binders(
    source: &[u8],
    tree: &Tree,
    markup: &mut Vec<QueryCandidate>,
    binders: &mut AuthoredVueEvidence,
    check_host: bool,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    if binders.work == 0 || binders.sites == 0 {
        return Ok(());
    }
    let Some(remaining) = binders.work.checked_sub(markup.len()) else {
        binders.work = 0;
        return Ok(());
    };
    binders.work = remaining;
    if !candidates_in_source_order(markup, cancellation)? {
        sort_cancellable_by(markup, cancellation, |left, right| {
            candidate_source_key(*left).cmp(&candidate_source_key(*right))
        })?;
    }
    let retained = |start, end, role, syntax| {
        markup
            .binary_search_by_key(&(start, end, role, syntax), |row| {
                (row.start, row.end, row.role, row.syntax)
            })
            .ok()
            .map(|index| markup[index])
    };
    for row in markup.iter().filter(|row| {
        row.role == StructuralRole::Definition
            && row.syntax == "html.attribute_name"
            && source.get(row.start..row.end) == Some(b"v-for".as_slice())
    }) {
        cancellation.check()?;
        if binders.work == 0 || binders.sites == 0 {
            break;
        }
        let Some((attribute, value)) = literal_markup::scope_result(
            vue_template::authored_directive_value(
                source,
                tree,
                row.start..row.end,
                &mut binders.work,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )?
        else {
            continue;
        };
        if retained(
            attribute.start,
            attribute.end,
            StructuralRole::Declaration,
            "html.attribute",
        )
        .is_none()
        {
            continue;
        }
        let Some(whole) = retained(
            value.start,
            value.end,
            StructuralRole::StringLiteral,
            "html.text",
        ) else {
            continue;
        };
        let Some(tokens) = literal_markup::scope_result(
            vue_v_for::authored_binding_tokens(
                source,
                value,
                &mut binders.work,
                binders.sites,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )?
        else {
            continue;
        };
        try_reserve_cancellable(
            &mut binders.candidates,
            tokens.len(),
            cancellation,
            "html-template-binder-allocation",
        )?;
        binders.sites -= tokens.len();
        if check_host
            && binders.corroboration_work > 0
            && literal_markup::scope_result(
                vue_template::corroborates_loop(
                    source,
                    tree,
                    &attribute,
                    &tokens,
                    &mut binders.corroboration_work,
                    || cancellation.check().is_err(),
                ),
                cancellation,
            )? == Some(true)
        {
            try_reserve_cancellable(
                &mut binders.corroborated,
                tokens.len(),
                cancellation,
                "html-host-binder-declarations",
            )?;
            binders
                .corroborated
                .extend(tokens.iter().map(|token| QueryCandidate {
                    start: token.start,
                    end: token.end,
                    role: StructuralRole::Reference,
                    syntax: "html.vue_v_for_authored_binder",
                    required: false,
                    native_depth: whole.native_depth,
                }));
        }
        binders
            .candidates
            .extend(tokens.into_iter().map(|token| QueryCandidate {
                start: token.start,
                end: token.end,
                role: StructuralRole::StringLiteral,
                syntax: "html.vue_v_for_binder_text",
                required: false,
                native_depth: whole.native_depth,
            }));
    }
    Ok(())
}

pub(super) fn collect_authored_filters(
    source: &[u8],
    tree: &Tree,
    markup: &[QueryCandidate],
    evidence: &mut AuthoredVueEvidence,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let Some(remaining) = evidence.filter_work.checked_sub(markup.len()) else {
        evidence.filter_work = 0;
        return Ok(());
    };
    evidence.filter_work = remaining;
    for row in markup
        .iter()
        .filter(|row| row.role == StructuralRole::StringLiteral && row.syntax == "html.text")
    {
        let sites = MAX_AUTHORED_BINDER_SITES - evidence.filters.len();
        if sites == 0 || evidence.filter_work == 0 {
            break;
        }
        let Some(names) = literal_markup::scope_result(
            vue_template::authored_filter_names(
                source,
                tree,
                row.start..row.end,
                &mut evidence.filter_work,
                sites,
                || cancellation.check().is_err(),
            ),
            cancellation,
        )?
        else {
            continue;
        };
        try_reserve_cancellable(
            &mut evidence.filters,
            names.len(),
            cancellation,
            "html-template-filter-allocation",
        )?;
        evidence
            .filters
            .extend(names.into_iter().map(|name| QueryCandidate {
                start: name.start,
                end: name.end,
                role: StructuralRole::Reference,
                syntax: "html.vue_filter_name",
                required: false,
                native_depth: row.native_depth,
            }));
    }
    Ok(())
}

pub(super) fn embedded_limits(
    limits: &AnalysisLimits,
    nodes: usize,
) -> Result<AnalysisLimits, AdapterError> {
    AnalysisLimits::new(
        limits.max_source_bytes(),
        nodes,
        limits.max_syntax_depth(),
        limits.max_embedded_ranges(),
        limits.max_reported_memory_bytes(),
        limits.syntax_stream().clone(),
        limits.ir_stream().clone(),
        limits.ir().clone(),
    )
    .map_err(|_| provider_failure("embedded-limits"))
}

fn astro_body_language(
    body: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    if body.kind() == "frontmatter_js_block" {
        return Ok(Some("typescript"));
    }
    let Some(element) = body.parent().filter(|node| !node.has_error()) else {
        return Ok(None);
    };
    let Some(tag) = start_tag(element) else {
        return Ok(None);
    };
    let mut attributes = 0usize;
    let mut cursor = tag.walk();
    for attribute in tag.named_children(&mut cursor) {
        cancellation.check()?;
        if attribute.kind() == "tag_name" {
            continue;
        }
        // Spread/shorthand attributes can supply a runtime type or src. They
        // are not evidence that the body is an attribute-free processed script.
        if attribute.kind() != "attribute" {
            return Ok(None);
        }
        attributes = attributes.saturating_add(1);
        let Some(name) = attribute
            .named_child(0)
            .filter(|node| node.kind() == "attribute_name")
            .and_then(|node| source.get(node.byte_range()))
        else {
            return Ok(None);
        };
        // Preprocessor declarations and dynamic type attributes cannot be routed
        // as CSS/JavaScript without evaluating an Astro build configuration.
        if name.eq_ignore_ascii_case(b"lang") || name.eq_ignore_ascii_case(b"language") {
            return Ok(None);
        }
        if name.eq_ignore_ascii_case(b"type")
            && attribute.named_child(1).is_some_and(|node| {
                matches!(
                    node.kind(),
                    "attribute_interpolation" | "attribute_backtick_string"
                )
            })
        {
            return Ok(None);
        }
    }
    // Astro processes attribute-free client scripts as TypeScript. An attribute
    // opts out of processing; src bodies and non-script data retain explicit gaps.
    // https://docs.astro.build/en/guides/client-side-scripts/
    if element.kind() == "script_element" && attributes == 0 {
        return Ok(Some("typescript"));
    }
    Ok(body_language(body, source, cancellation)?.filter(|language| *language != "html"))
}

fn body_language(
    body: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    let Some(element) = body.parent() else {
        return Ok(None);
    };
    if element.has_error() || !matches!(element.kind(), "script_element" | "style_element") {
        return Ok(None);
    }
    let mut ancestor = element.parent();
    while let Some(node) = ancestor {
        cancellation.check()?;
        if let Some(tag) = start_tag(node)
            && let Some(name) = tag
                .named_child(0)
                .and_then(|name| source.get(name.byte_range()))
            && [b"svg".as_slice(), b"math", b"noscript"]
                .iter()
                .any(|blocked| name.eq_ignore_ascii_case(blocked))
        {
            return Ok(None);
        }
        ancestor = node.parent();
    }
    let Some(tag) = start_tag(element) else {
        return Ok(None);
    };
    let mut kind = None;
    let mut legacy_language = None;
    let mut preprocessing_language = false;
    let mut cursor = tag.walk();
    for attribute in tag
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "attribute")
    {
        cancellation.check()?;
        let Some(name) = attribute
            .named_child(0)
            .and_then(|node| source.get(node.byte_range()))
        else {
            return Ok(None);
        };
        if name.eq_ignore_ascii_case(b"src") && element.kind() == "script_element" {
            return Ok(None);
        }
        if name.eq_ignore_ascii_case(b"lang") {
            preprocessing_language = true;
        }
        let destination = if name.eq_ignore_ascii_case(b"type") {
            &mut kind
        } else if name.eq_ignore_ascii_case(b"language") {
            &mut legacy_language
        } else {
            continue;
        };
        if destination.is_some() {
            return Ok(None);
        }
        let value = attribute
            .named_child(1)
            .and_then(|node| source.get(node.byte_range()))
            .unwrap_or_default();
        let value = unquote(value);
        // Encoded type values require HTML character-reference decoding. Never
        // guess a grammar from undecoded or conflicting routing attributes.
        if value.contains(&b'&') {
            return Ok(None);
        }
        *destination = Some(value);
    }
    if element.kind() == "style_element" {
        return Ok((kind
            .is_none_or(|kind| kind.is_empty() || kind.eq_ignore_ascii_case(b"text/css")))
        .then_some("css"));
    }
    if kind == Some(b"text/x-template".as_slice()) {
        return Ok((legacy_language.is_none() && !preprocessing_language).then_some("html"));
    }
    if let Some(kind) = kind {
        let declared_empty = kind.is_empty();
        let kind = kind.trim_ascii();
        return Ok((declared_empty
            || kind.eq_ignore_ascii_case(b"module")
            || javascript_type(kind))
        .then_some("javascript"));
    }
    Ok(legacy_language
        .is_none_or(|language| {
            language.is_empty()
                || JAVASCRIPT_TYPES
                    .iter()
                    .filter_map(|kind| kind.strip_prefix("text/"))
                    .any(|known| language.eq_ignore_ascii_case(known.as_bytes()))
        })
        .then_some("javascript"))
}

fn start_tag(node: Node<'_>) -> Option<Node<'_>> {
    node.named_child(0)
        .filter(|child| child.kind() == "start_tag")
}

fn unquote(value: &[u8]) -> &[u8] {
    match (value.first(), value.last()) {
        (Some(b'\''), Some(b'\'')) | (Some(b'"'), Some(b'"')) if value.len() >= 2 => {
            value.get(1..value.len() - 1).unwrap_or_default()
        }
        _ => value,
    }
}

fn javascript_type(value: &[u8]) -> bool {
    // Script type uses an essence match, not a MIME parse: parameters do not
    // turn an author data block into executable JavaScript (HTML scripting).
    JAVASCRIPT_TYPES
        .iter()
        .any(|kind| value.eq_ignore_ascii_case(kind.as_bytes()))
}

const JAVASCRIPT_TYPES: &[&str] = &[
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
];

mod literal_markup;
mod vue_markup;
mod vue_template;
mod vue_v_for;

pub use vue_markup::{
    NativeVueMarkupAttribute, NativeVueMarkupElement, NativeVueTemplateStructure,
};
pub use vue_template::{NativeVueKeyedLoop, NativeVueLoopBindings, NativeVueTemplateBindings};
pub use vue_v_for::{NativeVueAliasReference, NativeVueAliasUse};
