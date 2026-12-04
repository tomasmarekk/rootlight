//! Source-bound language interpretation for fenced Markdown examples.
//! Each body uses a separate native tree under the host's shared budgets;
//! neither fences nor container markers become input to the child grammar.

use super::*;
use std::{borrow::Cow, collections::HashSet};

const IMPORT_RECEIVER: &str = "javascript.markdown_import_receiver";

impl TreeSitterProvider {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn extract_markdown_code(
        &self,
        tree: &Tree,
        request: &ParseRequest<'_>,
        source: &NativeSourceView<'_>,
        traversal: &mut TraversalReport,
        candidates: &mut Vec<QueryCandidate>,
        max_facts: Option<usize>,
        context: &mut NativeParseContext,
        cancellation: &Cancellation,
    ) -> Result<EmbeddedExtractionLimits, AdapterError> {
        let maximum_ranges = request
            .limits()
            .max_embedded_ranges()
            .min(self.config.max_included_ranges());
        let mut limited = EmbeddedExtractionLimits::default();
        let mut file_text_source = None;
        let mut object_method_owners = Vec::new();

        for index in 0..candidates.len() {
            cancellation.check()?;
            let candidate = candidates[index];
            if candidate.syntax != "markdown.code_block"
                || candidate.role != StructuralRole::Signature
                || (!request.included_ranges().is_empty()
                    && !candidate_within_included_range(&candidate, request, source)?)
            {
                continue;
            }
            let block = tree
                .root_node()
                .named_descendant_for_byte_range(candidate.start, candidate.end)
                .filter(|node| {
                    node.kind() == "fenced_code_block"
                        && node.byte_range() == (candidate.start..candidate.end)
                })
                .ok_or_else(|| provider_failure("markdown-code-host-span"))?;
            let Some(language) =
                fence_language(block, source.as_bytes(), &self.registry, cancellation)?
            else {
                continue;
            };
            let family = self
                .registry
                .family_for_language(&language)
                .ok_or_else(|| provider_failure("markdown-code-language"))?;
            if matches!(family, GrammarFamily::Wesl | GrammarFamily::Ron) {
                continue;
            }
            let classic = language.as_str() == "visual-basic-classic";
            let mut cursor = block.walk();
            let body = block
                .named_children(&mut cursor)
                .find(|node| node.kind() == "code_fence_content");
            let Some(body) = body else {
                if family.is_cobol() {
                    continue;
                }
                candidates[index].syntax = if classic {
                    "markdown.classic_code_parsed"
                } else {
                    "markdown.code_parsed"
                };
                continue;
            };
            if family.is_cobol()
                && !cobol_physical_body(block, body, source.as_bytes(), cancellation)?
            {
                continue;
            }
            let remaining_nodes = request
                .limits()
                .max_syntax_nodes()
                .saturating_sub(traversal.processed_nodes);
            let Some(mut ranges) =
                inline_ranges(body, request, source, maximum_ranges, cancellation)?
            else {
                candidates[index].syntax = "markdown.code_limit";
                limited.context = true;
                continue;
            };
            let mut python_console = false;
            if family == GrammarFamily::Python
                && ranges.len() == 1
                && source
                    .projected_span(ranges[0].span())
                    .ok()
                    .is_some_and(|span| {
                        usize::try_from(span.start_byte()).ok() == Some(body.start_byte())
                            && usize::try_from(span.end_byte()).ok() == Some(body.end_byte())
                    })
            {
                match python_console_ranges(
                    body.byte_range(),
                    request,
                    source,
                    maximum_ranges,
                    cancellation,
                )? {
                    PythonConsoleRanges::OrdinaryCode => {}
                    PythonConsoleRanges::Prompts(prompts) => {
                        ranges = prompts;
                        python_console = true;
                    }
                    PythonConsoleRanges::Limit => {
                        candidates[index].syntax = "markdown.code_limit";
                        limited.context = true;
                        continue;
                    }
                }
            }
            if family.is_cobol()
                && !(ranges.len() == 1
                    && ranges.first().is_some_and(|range| {
                        source
                            .projected_span(range.span())
                            .ok()
                            .is_some_and(|span| {
                                usize::try_from(span.start_byte()).ok() == Some(body.start_byte())
                                    && usize::try_from(span.end_byte()).ok()
                                        == Some(body.end_byte())
                            })
                    }))
            {
                continue;
            }
            if remaining_nodes == 0 || context.remaining_progress_checks == 0 {
                candidates[index].syntax = "markdown.code_limit";
                limited.context = true;
                continue;
            }
            // Independent examples never coexist as parser inputs. Keep the
            // fragment cap for this tree and its nested replacements, while
            // syntax-node and native-work credit remain shared by the document.
            let mut used_ranges = ranges.len();
            let native_family = native_family_for_source(family, request.source().path().as_str());
            let ranges = ranges
                .into_iter()
                .map(|range| IncludedRange::new(range.span(), language.clone()))
                .collect();
            let limits =
                super::super::embedded::embedded_limits(request.limits(), remaining_nodes)?;
            let child_request = ParseRequest::new(
                request.source().clone(),
                language,
                request.encoding().clone(),
                ranges,
                &limits,
            )?;
            let policy = LineEndingPolicy::for_language(child_request.language().as_str());
            if policy != source.line_ending_policy() && file_text_source.is_none() {
                // A child's declared file-text interpretation must match its standalone
                // parser. Retain one admitted projection, with physical evidence unchanged.
                file_text_source = Some(NativeSourceView::new_with_policy(
                    request.source().bytes(),
                    request.encoding().as_str(),
                    policy,
                    request.limits().max_source_bytes(),
                    request
                        .limits()
                        .max_reported_memory_bytes()
                        .saturating_sub(source.owned_bytes()),
                    cancellation,
                )?);
            }
            let child_source = if policy == source.line_ending_policy() {
                source
            } else {
                file_text_source
                    .as_ref()
                    .ok_or_else(|| provider_failure("markdown-child-source-policy"))?
            };
            let child_body_range = child_source
                .to_projected_offset(source.to_physical_offset(body.start_byte())?)?
                ..child_source.to_projected_offset(source.to_physical_offset(body.end_byte())?)?;
            // CRLF folding preserves row counts and body columns; the native byte
            // origin follows the child's projection without rescanning the prefix.
            context.range_origin = (child_body_range.start, body.start_position());
            let parsed = match self.parse_native_tree_with_input(
                &child_request,
                &language_for(native_family),
                None,
                self.config.default_settings(),
                child_source,
                Some(&mut *context),
                None,
                0,
                cancellation,
                None,
            ) {
                Ok(parsed) => parsed,
                Err(AdapterError::ProviderFailed { code })
                    if matches!(
                        code.as_str(),
                        "syntax-node-parse-work-limit" | "syntax-depth-parse-work-limit"
                    ) =>
                {
                    cancellation.check()?;
                    context.remaining_progress_checks = 0;
                    candidates[index].syntax = "markdown.code_limit";
                    limited.context = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let child = inspect_parsed_tree(
                &parsed,
                &child_request,
                child_source,
                remaining_nodes,
                limits.max_syntax_depth(),
                cancellation,
            )?;
            let mut child_tree = parsed.tree;
            traversal.processed_nodes = traversal
                .processed_nodes
                .checked_add(child.processed_nodes)
                .ok_or_else(|| provider_failure("markdown-node-accounting"))?;
            traversal.max_depth = traversal.max_depth.max(child.max_depth);
            if parsed.projection_unavailable {
                traversal.coverage = CoverageStatus::Unknown;
                traversal.skipped_regions = traversal
                    .skipped_regions
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
                candidates[index].start = body.start_byte();
                candidates[index].end = body.end_byte();
                candidates[index].syntax = if family == GrammarFamily::Cpp {
                    "cpp.preprocessor_projection_unavailable"
                } else {
                    "c.preprocessor_projection_unavailable"
                };
                // The body-bound module attributes its gap to the C-family child while
                // the Markdown host and independent fences remain available.
                try_reserve_cancellable(
                    candidates,
                    1,
                    cancellation,
                    "markdown-c-module-allocation",
                )?;
                candidates.push(QueryCandidate {
                    start: body.start_byte(),
                    end: body.end_byte(),
                    role: StructuralRole::Module,
                    syntax: if family == GrammarFamily::Cpp {
                        "cpp.file"
                    } else {
                        "c.file"
                    },
                    required: true,
                    native_depth: candidate
                        .native_depth
                        .checked_add(1)
                        .ok_or(SinkError::AccountingOverflow)?,
                });
                continue;
            }
            let clean = child.primary_diagnostic.is_none();
            if let Some(diagnostic) = child.primary_diagnostic {
                traversal.primary_diagnostic.get_or_insert(diagnostic);
                traversal.skipped_regions = traversal
                    .skipped_regions
                    .checked_add(1)
                    .ok_or_else(|| provider_failure("markdown-coverage-accounting"))?;
                traversal.coverage = match diagnostic {
                    PrimaryDiagnostic::ErrorRecovery { .. }
                    | PrimaryDiagnostic::CProjectionUnavailable { .. } => CoverageStatus::Unknown,
                    _ if traversal.coverage == CoverageStatus::Unknown => CoverageStatus::Unknown,
                    _ => CoverageStatus::Bounded,
                };
                candidates[index].syntax = if child.fully_traversed {
                    embedded_fence_marker(family, classic, true)
                } else {
                    "markdown.code_limit"
                };
                if !child.fully_traversed {
                    limited.context = true;
                    continue;
                }
            } else {
                candidates[index].syntax = embedded_fence_marker(family, classic, false);
            }
            let pack = self
                .query_packs
                .get_for_tree(family, family, &child_tree, cancellation)
                .map_err(|error| error.into_adapter_error("embedded-query-pack"))?;
            let body_range = child_body_range;
            // FSharp whole-file context is intentionally unavailable in examples;
            // retain its host frame rather than promoting a fragment to that proof.
            let isolated_body = !matches!(
                family,
                GrammarFamily::FSharp | GrammarFamily::FSharpSignature
            ) && matches!(child_tree.included_ranges().as_slice(), [range]
                if range.start_byte == body_range.start && range.end_byte == body_range.end)
                && child_tree.root_node().start_byte() >= body_range.start
                && child_tree.root_node().end_byte() <= body_range.end;
            // Whole-file binding censuses must see only this independent example.
            // The prefix edit changes coordinates outside the parsed body; every
            // retained capture is checked and restored to host coordinates below.
            let query_source = if isolated_body {
                cancellation.check()?;
                child_tree.edit(&InputEdit {
                    start_byte: 0,
                    old_end_byte: body_range.start,
                    new_end_byte: 0,
                    start_position: Point::new(0, 0),
                    old_end_position: body.start_position(),
                    new_end_position: Point::new(0, 0),
                });
                cancellation.check()?;
                child_source
                    .as_bytes()
                    .get(body_range.clone())
                    .ok_or_else(|| provider_failure("markdown-code-body-source"))?
            } else {
                child_source.as_bytes()
            };
            let (mut captures, complete) = if let Some(maximum) = max_facts {
                let extraction = pack.extract(
                    family,
                    &child_tree,
                    query_source,
                    remaining_nodes,
                    maximum.saturating_sub(candidates.len()),
                    cancellation,
                )?;
                let complete = extraction.limit.is_none();
                limited.partition |= !complete;
                (extraction.candidates, complete)
            } else {
                (
                    pack.extract_identity(
                        family,
                        &child_tree,
                        query_source,
                        remaining_nodes,
                        cancellation,
                    )?,
                    true,
                )
            };
            let previous_method_owners = object_method_owners.len();
            let complete_python = clean && complete && family == GrammarFamily::Python;
            if complete_python
                && !captures.iter().any(|capture| {
                    capture.role == StructuralRole::Declaration
                        && matches!(
                            capture.syntax,
                            "python.module_variable"
                                | "python.conditional_module_variable"
                                | "python.module_context_variable"
                        )
                })
            {
                super::python_fence_bindings::refine(
                    &child_tree,
                    query_source,
                    &mut captures,
                    cancellation,
                )?;
            }
            let ordinary_python = complete_python && !python_console;
            if ordinary_python {
                limited.context |= !crate::query_pack::certify_markdown_python_formals(
                    &child_tree,
                    query_source,
                    &mut captures,
                    remaining_nodes,
                    cancellation,
                )?;
            }
            if clean && complete && child_request.language().as_str() == "javascript" {
                // The guest tree only sees admitted ranges, including fences
                // whose Markdown continuation bytes were excluded.
                mark_import_receivers(&child_tree, query_source, &mut captures, cancellation)?;
                if max_facts.is_some() && request.included_ranges().is_empty() {
                    collect_object_method_owners(
                        &child_tree,
                        &captures,
                        &mut object_method_owners,
                        cancellation,
                    )?;
                }
            }
            let method_owners = &mut object_method_owners[previous_method_owners..];
            if isolated_body {
                for capture in captures.iter_mut().chain(method_owners.iter_mut()) {
                    cancellation.check()?;
                    rebase_embedded_capture(capture, &body_range)?;
                }
                // Replacement extraction still consumes the original host frame.
                child_tree.edit(&InputEdit {
                    start_byte: 0,
                    old_end_byte: 0,
                    new_end_byte: body_range.start,
                    start_position: Point::new(0, 0),
                    old_end_position: Point::new(0, 0),
                    new_end_position: body.start_position(),
                });
                cancellation.check()?;
            }
            if family == GrammarFamily::Perl {
                limited.merge(self.extract_perl_replacements(
                    &child_tree,
                    &child_request,
                    source,
                    request.limits(),
                    traversal,
                    &mut captures,
                    max_facts.map(|maximum| maximum.saturating_sub(candidates.len())),
                    &mut used_ranges,
                    Some(&mut *context),
                    cancellation,
                )?);
            }
            if ordinary_python {
                limited.merge(super::super::embedded::python_doctest::extract(
                    &child_tree,
                    request,
                    child_source,
                    traversal,
                    &mut captures,
                    Some(body_range.clone()),
                    cancellation,
                )?);
            }
            if complete_python {
                let root = child_tree.root_node();
                try_reserve_cancellable(
                    &mut captures,
                    1,
                    cancellation,
                    "markdown-python-fence-scope",
                )?;
                captures.push(QueryCandidate {
                    start: root.start_byte(),
                    end: root.end_byte(),
                    role: StructuralRole::Signature,
                    syntax: "python.markdown_fence_scope",
                    required: true,
                    native_depth: 0,
                });
            }
            if policy != source.line_ending_policy() {
                for capture in captures.iter_mut().chain(method_owners.iter_mut()) {
                    cancellation.check()?;
                    capture.start = source
                        .to_projected_offset(child_source.to_physical_offset(capture.start)?)?;
                    capture.end = source
                        .to_projected_offset(child_source.to_physical_offset(capture.end)?)?;
                }
            }
            captures.retain(|capture| capture.role != StructuralRole::Root);
            ensure_embedded_data_module(family, body.byte_range(), &mut captures, cancellation)?;
            for capture in captures.iter_mut().chain(method_owners.iter_mut()) {
                cancellation.check()?;
                bind_embedded_capture(capture, &body.byte_range(), source.as_bytes().len())?;
            }
            try_reserve_cancellable(
                candidates,
                captures.len(),
                cancellation,
                "markdown-code-captures-allocation",
            )?;
            candidates.extend(captures);
        }
        // The completed host will admit these witnesses after its ordinary facts,
        // so an earlier example cannot consume a sibling example's budget.
        try_reserve_cancellable(
            candidates,
            object_method_owners.len(),
            cancellation,
            "markdown-code-captures-allocation",
        )?;
        candidates.append(&mut object_method_owners);
        Ok(limited)
    }
}

enum PythonConsoleRanges {
    OrdinaryCode,
    Prompts(Vec<IncludedRange>),
    Limit,
}

fn python_console_ranges(
    body: std::ops::Range<usize>,
    request: &ParseRequest<'_>,
    source: &NativeSourceView<'_>,
    maximum: usize,
    cancel: &Cancellation,
) -> Result<PythonConsoleRanges, AdapterError> {
    let text = source
        .as_bytes()
        .get(body.clone())
        .ok_or_else(|| provider_failure("markdown-python-console-body"))?;
    let mut offset = body.start;
    let mut indentation = None;
    let mut ranges = Vec::new();
    for line in text.split_inclusive(|&byte| byte == b'\n') {
        cancel.check()?;
        let end = offset + line.len();
        let spaces = line
            .iter()
            .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
            .count();
        let remainder = &line[spaces..];
        let primary = remainder.starts_with(b">>> ");
        let continuation = indentation == Some(spaces) && remainder.starts_with(b"... ");
        if ranges.is_empty() && !primary && !remainder.iter().all(u8::is_ascii_whitespace) {
            return Ok(PythonConsoleRanges::OrdinaryCode);
        }
        if primary || continuation {
            indentation = Some(spaces);
            if !super::append_range(
                &mut ranges,
                offset + spaces + 4,
                end,
                request,
                source,
                maximum,
                cancel,
            )? {
                return Ok(PythonConsoleRanges::Limit);
            }
        } else {
            indentation = None;
        }
        offset = end;
    }
    if ranges.is_empty() {
        Ok(PythonConsoleRanges::OrdinaryCode)
    } else {
        Ok(PythonConsoleRanges::Prompts(ranges))
    }
}

fn collect_object_method_owners(
    tree: &Tree,
    captures: &[QueryCandidate],
    owners: &mut Vec<QueryCandidate>,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let mut shapes = std::collections::BTreeMap::new();
    for capture in captures {
        cancellation.check()?;
        if capture.role == StructuralRole::Signature
            && capture.syntax == "javascript.source_object_shape"
        {
            shapes.insert((capture.start, capture.end), capture.native_depth);
        }
    }
    if shapes.is_empty() {
        return Ok(());
    }
    let root = tree.root_node();
    for &capture in captures {
        cancellation.check()?;
        if capture.role != StructuralRole::Declaration || capture.syntax != "javascript.method" {
            continue;
        }
        let Some(method) = root
            .named_descendant_for_byte_range(capture.start, capture.end)
            .filter(|node| {
                node.kind() == "method_definition"
                    && node.start_byte() == capture.start
                    && node.end_byte() == capture.end
                    && !node.has_error()
            })
        else {
            continue;
        };
        if !method.child_by_field_name("name").is_some_and(|name| {
            name.kind() == "property_identifier" && name.start_byte() == method.start_byte()
        }) {
            continue;
        }
        let Some(object) = method.parent().filter(|parent| parent.kind() == "object") else {
            continue;
        };
        let Some(&owner_depth) = shapes.get(&(object.start_byte(), object.end_byte())) else {
            continue;
        };
        try_reserve_cancellable(owners, 1, cancellation, "markdown-code-captures-allocation")?;
        owners.push(QueryCandidate {
            role: StructuralRole::Signature,
            syntax: MARKDOWN_OBJECT_METHOD_OWNER,
            required: false,
            native_depth: owner_depth
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?,
            ..capture
        });
    }
    Ok(())
}

fn mark_import_receivers(
    tree: &Tree,
    source: &[u8],
    captures: &mut [QueryCandidate],
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let root = tree.root_node();
    if root.kind() != "program" || root.has_error() {
        return Ok(());
    }
    let mut imports = HashSet::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        cancellation.check()?;
        match statement.kind() {
            "comment" | "expression_statement" | "empty_statement" => {}
            "import_statement" => {
                if !collect_local_import_names(statement, source, &mut imports, cancellation)? {
                    return Ok(());
                }
            }
            // Only these statement forms exclude unexamined module bindings.
            _ => return Ok(()),
        }
    }
    if imports.is_empty() {
        return Ok(());
    }
    let mut receivers = HashSet::new();
    for statement in root.named_children(&mut cursor) {
        cancellation.check()?;
        if let Some(node) = direct_member_receiver(statement)
            && name(node, source).is_some_and(|name| imports.contains(&name))
        {
            receivers
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            receivers.insert((node.start_byte(), node.end_byte()));
        }
    }
    for capture in captures {
        cancellation.check()?;
        if capture.role == StructuralRole::Reference
            && capture.syntax == "javascript.identifier"
            && receivers.contains(&(capture.start, capture.end))
        {
            capture.syntax = IMPORT_RECEIVER;
        }
    }
    Ok(())
}

fn collect_local_import_names<'source>(
    statement: Node<'_>,
    source: &'source [u8],
    imports: &mut HashSet<Cow<'source, str>>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut cursor = statement.walk();
    let Some(clause) = statement
        .named_children(&mut cursor)
        .find(|node| node.kind() == "import_clause")
    else {
        return Ok(statement.child_by_field_name("source").is_some());
    };
    let mut cursor = clause.walk();
    for binding in clause.named_children(&mut cursor) {
        cancellation.check()?;
        match binding.kind() {
            "identifier" | "namespace_import" => {
                let local = if binding.kind() == "identifier" {
                    Some(binding)
                } else {
                    binding.named_child(0)
                };
                if !insert_import_name(local, source, imports)? {
                    return Ok(false);
                }
            }
            "named_imports" => {
                let mut cursor = binding.walk();
                for specifier in binding.named_children(&mut cursor) {
                    cancellation.check()?;
                    if specifier.kind() == "comment" {
                        continue;
                    }
                    let local = specifier
                        .child_by_field_name("alias")
                        .or_else(|| specifier.child_by_field_name("name"));
                    if specifier.kind() != "import_specifier"
                        || !insert_import_name(local, source, imports)?
                    {
                        return Ok(false);
                    }
                }
            }
            "comment" => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn direct_member_receiver(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let expression = statement.named_child(0)?;
    let member = if expression.kind() == "call_expression" {
        expression.child_by_field_name("function")?
    } else {
        expression
    };
    if !matches!(member.kind(), "member_expression" | "subscript_expression") {
        return None;
    }
    member
        .child_by_field_name("object")
        .filter(|node| node.kind() == "identifier")
}

fn insert_import_name<'source>(
    local: Option<Node<'_>>,
    source: &'source [u8],
    imports: &mut HashSet<Cow<'source, str>>,
) -> Result<bool, AdapterError> {
    let Some(name) = local.and_then(|node| name(node, source)) else {
        return Ok(false);
    };
    imports
        .try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    Ok(imports.insert(name))
}

fn name<'source>(node: Node<'_>, source: &'source [u8]) -> Option<Cow<'source, str>> {
    if node.kind() != "identifier" {
        return None;
    }
    rootlight_adapter_sdk::canonical_ecmascript_identifier(node.utf8_text(source).ok()?, 4096)
}

fn rebase_embedded_capture(
    capture: &mut QueryCandidate,
    body: &std::ops::Range<usize>,
) -> Result<(), AdapterError> {
    if capture.start > capture.end || capture.end > body.len() {
        return Err(provider_failure("markdown-code-capture-span"));
    }
    let start = body
        .start
        .checked_add(capture.start)
        .ok_or(SinkError::AccountingOverflow)?;
    let end = body
        .start
        .checked_add(capture.end)
        .ok_or(SinkError::AccountingOverflow)?;
    capture.start = start;
    capture.end = end;
    Ok(())
}

fn bind_embedded_capture(
    capture: &mut QueryCandidate,
    body: &std::ops::Range<usize>,
    host_length: usize,
) -> Result<(), AdapterError> {
    let file_module = capture.role == StructuralRole::Module && capture.syntax.ends_with(".file");
    // Some native file roots deliberately include the entire physical input.
    // Only their synthetic root facts may be rebound; child evidence must fit
    // its original fence without clipping or borrowing neighboring examples.
    let synthetic_root = capture.native_depth == 0
        && capture.start == 0
        && capture.end == host_length
        && ((capture.role == StructuralRole::Scope && capture.syntax.ends_with(".file"))
            || (capture.role == StructuralRole::Expression
                && (capture.syntax.ends_with(".source_availability")
                    || matches!(
                        capture.syntax,
                        "assembly.file_semantics" | "pascal.file_semantics"
                    ))));
    if file_module || synthetic_root {
        capture.start = body.start;
        capture.end = body.end;
    }
    if capture.start < body.start || capture.end > body.end {
        return Err(provider_failure("markdown-code-capture-span"));
    }
    Ok(())
}

fn ensure_embedded_data_module(
    family: GrammarFamily,
    body: std::ops::Range<usize>,
    captures: &mut Vec<QueryCandidate>,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    cancellation.check()?;
    let syntax = match family {
        GrammarFamily::Yaml => "yaml.file",
        GrammarFamily::Toml => "toml.file",
        _ => return Ok(()),
    };
    if body.is_empty() {
        return Ok(());
    }
    // Recovery may omit the native stream/document while retaining data facts.
    // Their body-bound owner must also survive identity-only extraction.
    let module = QueryCandidate {
        start: body.start,
        end: body.end,
        role: StructuralRole::Module,
        syntax,
        required: true,
        native_depth: 0,
    };
    let mut found = false;
    for capture in captures.iter_mut() {
        cancellation.check()?;
        if capture.role == StructuralRole::Module && capture.syntax == syntax {
            *capture = module;
            found = true;
        }
    }
    if !found {
        try_reserve_cancellable(
            captures,
            1,
            cancellation,
            "markdown-code-captures-allocation",
        )?;
        captures.push(module);
    }
    Ok(())
}

fn cobol_physical_body(
    block: Node<'_>,
    body: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let opening = block.start_byte();
    let start = body.start_byte();
    let end = body.end_byte();
    if block.start_position().column != 0
        || block.has_error()
        || block.is_missing()
        || body.has_error()
        || body.is_missing()
        || (opening != 0 && source.get(opening - 1) != Some(&b'\n'))
        || !source
            .get(opening)
            .is_some_and(|byte| matches!(*byte, b'`' | b'~'))
        || start >= end
        || source.get(start..end).is_none()
        || body.start_position().column != 0
        || (start != 0 && source.get(start - 1) != Some(&b'\n'))
        || (end != source.len() && source.get(end - 1) != Some(&b'\n'))
    {
        return Ok(false);
    }
    let mut ancestor = block.parent();
    loop {
        cancellation.check()?;
        match ancestor {
            Some(parent) if parent.kind() == "document" => break,
            Some(parent) if parent.kind() == "section" => ancestor = parent.parent(),
            Some(parent)
                if parent.is_error()
                    && parent.parent().is_none()
                    && parent.byte_range() == (0..source.len())
                    && parent.start_position() == Point::new(0, 0)
                    && parent.named_child_count() == 1
                    && parent.named_child(0) == Some(block)
                    && block.byte_range() == (0..source.len())
                    && end == source.len() =>
            {
                // An unclosed EOF fence can be clean beneath the host's sole
                // root recovery node. Child parsing never clears that host gap.
                break;
            }
            _ => return Ok(false),
        }
    }
    // Fixed-column scanning cannot consume deindented or disjoint container
    // fragments as if they were a physical document. Keep those fences opaque.
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        cancellation.check()?;
        if child.kind() != "block_continuation" || child.start_byte() != child.end_byte() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn embedded_fence_marker(family: GrammarFamily, classic: bool, error: bool) -> &'static str {
    match (family, classic, error) {
        (GrammarFamily::FSharp, _, false) => "markdown.fsharp_code_parsed",
        (GrammarFamily::FSharp, _, true) => "markdown.fsharp_code_error",
        (GrammarFamily::FSharpSignature, _, false) => "markdown.fsharp_signature_code_parsed",
        (GrammarFamily::FSharpSignature, _, true) => "markdown.fsharp_signature_code_error",
        (GrammarFamily::CobolFixed, _, false) => "markdown.cobol_fixed_code_parsed",
        (GrammarFamily::CobolFixed, _, true) => "markdown.cobol_fixed_code_error",
        (GrammarFamily::CobolFree, _, false) => "markdown.cobol_free_code_parsed",
        (GrammarFamily::CobolFree, _, true) => "markdown.cobol_free_code_error",
        (_, true, false) => "markdown.classic_code_parsed",
        (_, true, true) => "markdown.classic_code_error",
        (_, false, false) => "markdown.code_parsed",
        (_, false, true) => "markdown.code_error",
    }
}

fn fence_language(
    block: Node<'_>,
    source: &[u8],
    registry: &GrammarRegistry,
    cancellation: &Cancellation,
) -> Result<Option<LanguageId>, AdapterError> {
    if block.has_error() {
        return Ok(None);
    }
    let mut cursor = block.walk();
    for info in block.named_children(&mut cursor) {
        cancellation.check()?;
        if info.kind() != "info_string" {
            continue;
        }
        let Some(label) = info.named_child(0).filter(|node| node.kind() == "language") else {
            return Ok(None);
        };
        let text = source
            .get(label.byte_range())
            .ok_or_else(|| provider_failure("markdown-code-language-span"))?;
        let text = match text {
            b"js" => b"javascript".as_slice(),
            b"ts" => b"typescript",
            b"py" => b"python",
            b"rs" => b"rust",
            b"sh" => b"bash",
            b"c++" => b"cpp",
            b"c#" => b"csharp",
            b"yml" => b"yaml",
            b"ps1" => b"powershell",
            _ => text,
        };
        // Markdown examples are opaque text unless a different native language
        // is declared. Do not recursively interpret a document as executable code.
        return Ok(registry
            .descriptors()
            .iter()
            .find(|descriptor| {
                descriptor.language().as_str() != "markdown"
                      // CUDA's scanner contract admits complete standalone inputs.
                      && descriptor.family() != GrammarFamily::Cuda
                      // Liquid binding certificates require a complete physical source.
                      && descriptor.family() != GrammarFamily::Liquid
                    && descriptor.language().as_str().as_bytes() == text
            })
            .map(|descriptor| descriptor.language().clone()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::{
        AnalysisLimits, BatchThresholds, EncodingId, GenerationBoundSnapshot, StreamLimits,
    };
    use rootlight_ir::IrLimits;
    use rootlight_vfs::{RelativePath, RepositoryRoot};
    use std::{
        path::Path,
        time::{Duration, Instant},
    };

    #[test]
    fn embedded_file_roots_are_bound_to_their_own_body() {
        for (role, syntax) in [
            (StructuralRole::Module, "glsl.file"),
            (StructuralRole::Scope, "glsl.file"),
            (StructuralRole::Scope, "hlsl.file"),
            (StructuralRole::Scope, "wgsl.file"),
            (StructuralRole::Expression, "wgsl.source_availability"),
            (StructuralRole::Expression, "assembly.file_semantics"),
            (StructuralRole::Expression, "pascal.file_semantics"),
        ] {
            for body in [8..25, 40..57] {
                let mut capture = QueryCandidate {
                    start: 0,
                    end: 64,
                    role,
                    syntax,
                    required: matches!(role, StructuralRole::Module | StructuralRole::Scope),
                    native_depth: 0,
                };
                let expected = QueryCandidate {
                    start: body.start,
                    end: body.end,
                    ..capture
                };
                bind_embedded_capture(&mut capture, &body, 64).unwrap();
                assert_eq!(capture, expected);
                bind_embedded_capture(&mut capture, &body, 64).unwrap();
                assert_eq!(capture, expected);
            }
        }
    }

    #[test]
    fn isolated_body_capture_rebase_rejects_foreign_or_reversed_ranges() {
        for (start, end) in [(0, 18), (5, 4), (17, 18)] {
            let mut capture = QueryCandidate {
                start,
                end,
                role: StructuralRole::Definition,
                syntax: "idris.function_name",
                required: true,
                native_depth: 0,
            };
            let original = capture;
            assert!(matches!(
                rebase_embedded_capture(&mut capture, &(8..25)),
                Err(AdapterError::ProviderFailed { code })
                    if code.as_str() == "markdown-code-capture-span"
            ));
            assert_eq!(capture, original);
        }
        let mut capture = QueryCandidate {
            start: 3,
            end: 7,
            role: StructuralRole::Definition,
            syntax: "idris.function_name",
            required: true,
            native_depth: 0,
        };
        rebase_embedded_capture(&mut capture, &(8..25)).unwrap();
        assert_eq!((capture.start, capture.end), (11, 15));
        bind_embedded_capture(&mut capture, &(8..25), 64).unwrap();
    }

    #[test]
    fn embedded_nonroot_captures_cannot_be_cropped_into_the_body() {
        for (role, syntax, depth, range) in [
            (StructuralRole::Scope, "wgsl.file", 1, 0..64),
            (StructuralRole::Scope, "wgsl.file", 0, 0..63),
            (StructuralRole::Scope, "wgsl.body", 0, 0..64),
            (StructuralRole::Definition, "wgsl.file", 0, 0..64),
            (StructuralRole::Expression, "wgsl.file", 0, 0..64),
            (
                StructuralRole::Expression,
                "unknown.file_semantics",
                0,
                0..64,
            ),
            (
                StructuralRole::Expression,
                "assembly.file_semantics",
                1,
                0..64,
            ),
            (
                StructuralRole::Expression,
                "pascal.file_semantics",
                0,
                0..63,
            ),
            (
                StructuralRole::Expression,
                "wgsl.source_availability",
                1,
                0..64,
            ),
            (StructuralRole::Reference, "glsl.identifier", 2, 7..12),
            (StructuralRole::Declaration, "hlsl.function", 1, 12..26),
        ] {
            let mut capture = QueryCandidate {
                start: range.start,
                end: range.end,
                role,
                syntax,
                required: true,
                native_depth: depth,
            };
            let original = capture;
            assert!(matches!(
                bind_embedded_capture(&mut capture, &(8..25), 64),
                Err(AdapterError::ProviderFailed { code })
                    if code.as_str() == "markdown-code-capture-span"
            ));
            assert_eq!(capture, original);
        }
        let mut inside = QueryCandidate {
            start: 10,
            end: 15,
            role: StructuralRole::Definition,
            syntax: "wgsl.name",
            required: true,
            native_depth: 1,
        };
        let original = inside;
        bind_embedded_capture(&mut inside, &(8..25), 64).unwrap();
        assert_eq!(inside, original);
    }

    #[test]
    fn embedded_data_module_is_required_with_or_without_optional_captures() {
        for (family, syntax, comment_syntax) in [
            (GrammarFamily::Yaml, "yaml.file", "yaml.comment"),
            (GrammarFamily::Toml, "toml.file", "toml.comment"),
        ] {
            let module = QueryCandidate {
                start: 8,
                end: 25,
                role: StructuralRole::Module,
                syntax,
                required: true,
                native_depth: 0,
            };
            let comment = QueryCandidate {
                start: 10,
                end: 12,
                role: StructuralRole::Comment,
                syntax: comment_syntax,
                required: false,
                native_depth: 3,
            };
            let cancellation = Cancellation::new();
            let mut identity = Vec::new();
            ensure_embedded_data_module(family, 8..25, &mut identity, &cancellation).unwrap();
            assert_eq!(identity, vec![module]);
            let mut full = vec![comment];
            ensure_embedded_data_module(family, 8..25, &mut full, &cancellation).unwrap();
            assert_eq!(full, vec![comment, module]);
            assert_eq!(
                identity.iter().filter(|capture| capture.required).count(),
                full.iter().filter(|capture| capture.required).count()
            );
        }
    }

    #[test]
    fn embedded_data_module_reuses_existing_capture_and_body_identity() {
        for (family, syntax, scope_syntax) in [
            (GrammarFamily::Yaml, "yaml.file", "yaml.document"),
            (GrammarFamily::Toml, "toml.file", "toml.array"),
        ] {
            let scope = QueryCandidate {
                start: 9,
                end: 21,
                role: StructuralRole::Scope,
                syntax: scope_syntax,
                required: true,
                native_depth: 4,
            };
            let existing = QueryCandidate {
                start: 12,
                end: 13,
                role: StructuralRole::Module,
                syntax,
                required: false,
                native_depth: 7,
            };
            let expected = vec![
                scope,
                QueryCandidate {
                    start: 8,
                    end: 25,
                    required: true,
                    native_depth: 0,
                    ..existing
                },
            ];
            let mut captures = vec![scope, existing];
            let cancellation = Cancellation::new();
            ensure_embedded_data_module(family, 8..25, &mut captures, &cancellation).unwrap();
            assert_eq!(captures, expected);
            ensure_embedded_data_module(family, 8..25, &mut captures, &cancellation).unwrap();
            assert_eq!(captures, expected);
        }
    }

    #[test]
    fn embedded_data_module_does_not_change_other_languages_or_empty_bodies() {
        let original = QueryCandidate {
            start: 12,
            end: 13,
            role: StructuralRole::Module,
            syntax: "rust.file",
            required: false,
            native_depth: 7,
        };
        for (family, body) in [
            (GrammarFamily::Rust, 8..25),
            (GrammarFamily::Json, 8..25),
            (GrammarFamily::Yaml, 8..8),
            (GrammarFamily::Toml, 8..8),
        ] {
            let mut captures = vec![original];
            ensure_embedded_data_module(family, body, &mut captures, &Cancellation::new()).unwrap();
            assert_eq!(captures, vec![original]);
        }
    }

    #[test]
    fn embedded_data_module_propagates_cancellation_without_mutating_captures() {
        let cancellation = Cancellation::new();
        assert!(cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest));
        for captures in [
            Vec::new(),
            vec![QueryCandidate {
                start: 12,
                end: 13,
                role: StructuralRole::Module,
                syntax: "yaml.file",
                required: false,
                native_depth: 7,
            }],
        ] {
            let mut actual = captures.clone();
            assert!(matches!(
                ensure_embedded_data_module(GrammarFamily::Yaml, 8..25, &mut actual, &cancellation),
                Err(AdapterError::Cancelled {
                    reason: rootlight_cancel::CancellationReason::ClientRequest
                })
            ));
            assert_eq!(actual, captures);
        }
    }

    #[test]
    fn exhausted_native_work_is_not_renewed_for_the_next_fence() {
        let source = format!(
            "~~~rust\nfn nested() {{ {}1{} }}\n~~~\n\n~~~rust\nfn later() {{}}\n~~~\n",
            "(".repeat(20_000),
            ")".repeat(20_000)
        );
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("examples.md"), &source).unwrap();
        let repository_id = "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".parse().unwrap();
        let repository = RepositoryRoot::open(repository_id, temporary.path()).unwrap();
        let snapshot = repository
            .snapshot(
                &RelativePath::parse(Path::new("examples.md")).unwrap(),
                u64::try_from(source.len()).unwrap(),
            )
            .unwrap();
        let source_ref = SourceRef::new(
            repository_id,
            "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
                .parse()
                .unwrap(),
            SourceSpan::new(snapshot.file(), 0, u64::try_from(source.len()).unwrap()).unwrap(),
            snapshot.content_hash(),
            None,
        );
        let stream = StreamLimits::new(
            64,
            4096,
            4 * 1024 * 1024,
            64,
            64 * 1024,
            128 * 1024,
            BatchThresholds::new(128, 256 * 1024, 8, 4096).unwrap(),
        )
        .unwrap();
        let limits = AnalysisLimits::new(
            source.len(),
            100_000,
            256,
            32,
            8 * 1024 * 1024,
            stream.clone(),
            stream,
            IrLimits::default(),
        )
        .unwrap();
        let settings = ParserSettings::new(1024).unwrap();
        let provider = TreeSitterProvider::new(
            RuntimeConfig::new(source.len(), 100_000, 256, 32, 8, 1, 1024 * 1024, settings)
                .unwrap(),
        )
        .unwrap();
        let request = ParseRequest::new(
            GenerationBoundSnapshot::new(&snapshot, &source_ref).unwrap(),
            LanguageId::new("markdown").unwrap(),
            EncodingId::new("utf-8").unwrap(),
            Vec::new(),
            &limits,
        )
        .unwrap();
        let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(30));
        let view = provider
            .native_source_view(&request, &cancellation)
            .unwrap();
        let host = provider
            .prepare_tree(&request, None, &[], settings, &view, &cancellation, None)
            .unwrap();
        assert!(host.traversal.fully_traversed);
        for credit in [0, 1] {
            let mut traversal = inspect_tree(
                &host.tree,
                &request,
                &view,
                limits.max_syntax_nodes(),
                limits.max_syntax_depth(),
                &cancellation,
            )
            .unwrap();
            let host_nodes = traversal.processed_nodes;
            let mut candidates = provider
                .query_packs
                .get(GrammarFamily::Markdown)
                .unwrap()
                .extract(
                    GrammarFamily::Markdown,
                    &host.tree,
                    source.as_bytes(),
                    limits.max_syntax_nodes(),
                    4096,
                    &cancellation,
                )
                .unwrap()
                .candidates;
            let mut context = NativeParseContext {
                expression_envelope: None,
                range_origin: (0, Point::new(0, 0)),
                remaining_progress_checks: credit,
            };
            let bounded = provider
                .extract_markdown_code(
                    &host.tree,
                    &request,
                    &view,
                    &mut traversal,
                    &mut candidates,
                    Some(4096),
                    &mut context,
                    &cancellation,
                )
                .unwrap();
            assert!(bounded.context);
            assert!(!bounded.partition);
            assert_eq!(context.remaining_progress_checks, 0);
            assert_eq!(traversal.processed_nodes, host_nodes);
            assert_eq!(
                candidates
                    .iter()
                    .filter(|candidate| candidate.syntax == "markdown.code_limit")
                    .count(),
                2
            );
            assert!(
                !candidates
                    .iter()
                    .any(|candidate| candidate.syntax.starts_with("rust."))
            );
            assert_eq!(provider.stats().checked_out_parsers, 0);
        }
    }
}
