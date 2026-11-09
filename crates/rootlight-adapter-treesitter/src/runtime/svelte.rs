//! Svelte body grammars require native top-level ownership and literal routing.
//! Template operands and framework bindings are not child-language source frames.

use super::*;

impl TreeSitterProvider {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn extract_svelte(
        &self,
        tree: &Tree,
        request: &ParseRequest<'_>,
        source: &NativeSourceView<'_>,
        traversal: &mut TraversalReport,
        candidates: &mut Vec<QueryCandidate>,
        max_facts: Option<usize>,
        cancellation: &Cancellation,
    ) -> Result<EmbeddedExtractionLimits, AdapterError> {
        let mut limited = EmbeddedExtractionLimits::default();
        // A cropped native document must not promote a nested tag to a top-level
        // Svelte script. Markdown examples retain markup and explicit body gaps.
        if !request.included_ranges().is_empty()
            || !traversal.fully_traversed
            || tree.root_node().has_error()
            || !matches!(tree.included_ranges().as_slice(), [range] if range.start_byte == 0 && range.end_byte >= source.as_bytes().len())
            || tree.root_node().end_byte() != source.as_bytes().len()
            || !(tree.root_node().start_byte() == 0
                || tree.root_node().start_byte() == 3
                    && source.as_bytes().starts_with(b"\xef\xbb\xbf"))
            || source.physical_bytes() != request.source().bytes().len()
            || request.source().source_ref().span().start_byte() != 0
            || usize::try_from(request.source().source_ref().span().end_byte()).ok()
                != Some(request.source().bytes().len())
        {
            return Ok(limited);
        }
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
        let host_count = candidates.len();
        for index in 0..host_count {
            cancellation.check()?;
            let candidate = candidates[index];
            if candidate.syntax != "svelte.embedded_text"
                || candidate.role != StructuralRole::Signature
            {
                continue;
            }
            let body = tree
                .root_node()
                .named_descendant_for_byte_range(candidate.start, candidate.end)
                .filter(|node| {
                    node.kind() == "raw_text"
                        && node.byte_range() == (candidate.start..candidate.end)
                })
                .ok_or_else(|| provider_failure("svelte-body-native-span"))?;
            let Some(language) = body_language(body, source.as_bytes(), cancellation)? else {
                continue;
            };
            if candidate.start == candidate.end {
                continue;
            }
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
                candidates[index].syntax = "svelte.embedded_limit";
                limited.context = true;
                continue;
            }
            parsed_ranges += 1;
            let limits = super::embedded::embedded_limits(request.limits(), remaining_nodes)?;
            let language_id =
                LanguageId::new(language).map_err(|_| provider_failure("svelte-body-language"))?;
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
            let child = self.prepare_tree(
                &child_request,
                None,
                &[],
                self.config.default_settings(),
                source,
                cancellation,
                None,
            )?;
            traversal.processed_nodes = traversal
                .processed_nodes
                .checked_add(child.traversal.processed_nodes)
                .ok_or(SinkError::AccountingOverflow)?;
            traversal.max_depth = traversal.max_depth.max(child.traversal.max_depth);
            if !child.traversal.fully_traversed {
                if let Some(diagnostic) = child.traversal.primary_diagnostic {
                    traversal.primary_diagnostic.get_or_insert(diagnostic);
                }
                traversal.skipped_regions = traversal
                    .skipped_regions
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
                traversal.coverage = if traversal.coverage == CoverageStatus::Unknown
                    || matches!(
                        child.traversal.primary_diagnostic,
                        Some(PrimaryDiagnostic::ErrorRecovery { .. })
                    ) {
                    CoverageStatus::Unknown
                } else {
                    CoverageStatus::Bounded
                };
                candidates[index].syntax = "svelte.embedded_limit";
                limited.context = true;
                continue;
            }
            // A recovered child cannot donate any declarations. Keep the exact
            // host body as a parse gap instead of retaining healthy-looking names.
            if let Some(diagnostic) = child.traversal.primary_diagnostic {
                traversal.primary_diagnostic.get_or_insert(diagnostic);
                traversal.skipped_regions = traversal
                    .skipped_regions
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
                traversal.coverage =
                    if matches!(diagnostic, PrimaryDiagnostic::ErrorRecovery { .. })
                        || traversal.coverage == CoverageStatus::Unknown
                    {
                        CoverageStatus::Unknown
                    } else {
                        CoverageStatus::Bounded
                    };
                candidates[index].syntax = if child.traversal.fully_traversed {
                    "svelte.embedded_parse_error"
                } else {
                    limited.context = true;
                    "svelte.embedded_limit"
                };
                continue;
            }
            if language == "javascript" {
                let remaining = request
                    .limits()
                    .max_syntax_nodes()
                    .saturating_sub(traversal.processed_nodes);
                let check = javascript_body(&child.tree, remaining, cancellation)?;
                traversal.processed_nodes = traversal
                    .processed_nodes
                    .checked_add(check.visited)
                    .ok_or(SinkError::AccountingOverflow)?;
                if !check.admitted {
                    if check.exhausted {
                        candidates[index].syntax = "svelte.embedded_limit";
                        limited.context = true;
                    } else {
                        candidates[index].syntax = "svelte.javascript_subset_unavailable";
                    }
                    continue;
                }
            }
            let pack = self
                .query_packs
                .get_for_native(
                    child.family,
                    native_family_for_source(child.family, request.source().path().as_str()),
                    cancellation,
                )
                .map_err(|error| error.into_adapter_error("svelte-body-query-pack"))?;
            let remaining_nodes = request
                .limits()
                .max_syntax_nodes()
                .saturating_sub(traversal.processed_nodes);
            let mut captures = if let Some(maximum) = max_facts {
                let extraction = pack.extract(
                    child.family,
                    &child.tree,
                    source.as_bytes(),
                    remaining_nodes,
                    maximum.saturating_sub(candidates.len()),
                    cancellation,
                )?;
                limited.partition |= extraction.limit.is_some();
                extraction.candidates
            } else {
                pack.extract_identity(
                    child.family,
                    &child.tree,
                    source.as_bytes(),
                    remaining_nodes,
                    cancellation,
                )?
            };
            captures.retain(|capture| capture.role != StructuralRole::Root);
            for capture in &mut captures {
                cancellation.check()?;
                if capture.role == StructuralRole::Module {
                    capture.start = candidate.start;
                    capture.end = candidate.end;
                }
                if capture.start < candidate.start || capture.end > candidate.end {
                    return Err(provider_failure("svelte-child-candidate-span"));
                }
            }
            try_reserve_cancellable(
                candidates,
                captures.len(),
                cancellation,
                "svelte-child-candidates-allocation",
            )?;
            candidates.extend(captures);
            candidates[index].syntax = match language {
                "javascript" => "svelte.embedded_javascript",
                "typescript" => "svelte.embedded_typescript",
                "css" => "svelte.embedded_css",
                _ => return Err(provider_failure("svelte-body-language")),
            };
        }
        Ok(limited)
    }
}

fn literal<'a>(node: Node<'_>, source: &'a [u8]) -> Option<&'a [u8]> {
    if node.has_error() || node.is_missing() {
        return None;
    }
    match node.kind() {
        "attribute_value" if node.named_child_count() == 0 => source.get(node.byte_range()),
        "quoted_attribute_value" if node.named_child_count() == 1 => {
            let value = node.named_child(0)?;
            (value.kind() == "attribute_value" && value.named_child_count() == 0)
                .then(|| source.get(value.byte_range()))
                .flatten()
        }
        _ => None,
    }
}

fn body_language(
    body: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    let Some(element) = body.parent().filter(|node| {
        !node.has_error()
            && matches!(node.kind(), "script_element" | "style_element")
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "document")
    }) else {
        return Ok(None);
    };
    let mut cursor = element.walk();
    let Some(tag) = element
        .named_children(&mut cursor)
        .find(|node| node.kind() == "start_tag")
    else {
        return Ok(None);
    };
    let script = element.kind() == "script_element";
    let mut lang = None;
    let mut context = false;
    let mut module = false;
    let mut kind = None;
    let mut cursor = tag.walk();
    for attribute in tag.named_children(&mut cursor) {
        cancellation.check()?;
        if attribute.kind() == "tag_name" {
            continue;
        }
        if attribute.kind() != "attribute" || attribute.has_error() {
            return Ok(None);
        }
        let Some(name) = attribute
            .named_child(0)
            .filter(|name| name.kind() == "attribute_name" && name.named_child_count() == 0)
            .and_then(|name| source.get(name.byte_range()))
        else {
            return Ok(None);
        };
        match name {
            b"lang" if lang.is_none() => {
                lang = attribute
                    .named_child(1)
                    .and_then(|value| literal(value, source));
                if lang.is_none() {
                    return Ok(None);
                }
            }
            b"context" if script && !context && !module => {
                if attribute
                    .named_child(1)
                    .and_then(|value| literal(value, source))
                    != Some(b"module")
                {
                    return Ok(None);
                }
                context = true;
            }
            b"module" if script && !module && !context && attribute.named_child_count() == 1 => {
                module = true;
            }
            b"type" if kind.is_none() => {
                kind = attribute
                    .named_child(1)
                    .and_then(|value| literal(value, source));
                if kind.is_none() {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
    }
    if script {
        if kind.is_some_and(|kind| {
            !matches!(
                kind,
                b"text/javascript" | b"application/javascript" | b"module"
            )
        }) {
            return Ok(None);
        }
        Ok(match lang {
            None | Some(b"js" | b"javascript") => Some("javascript"),
            Some(b"ts" | b"typescript") if kind.is_none() => Some("typescript"),
            _ => None,
        })
    } else {
        Ok(
            (matches!(lang, None | Some(b"css")) && matches!(kind, None | Some(b"text/css")))
                .then_some("css"),
        )
    }
}

struct JavascriptBody {
    admitted: bool,
    exhausted: bool,
    visited: usize,
}

fn javascript_body(
    tree: &Tree,
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<JavascriptBody, AdapterError> {
    let mut result = JavascriptBody {
        admitted: false,
        exhausted: false,
        visited: 0,
    };
    let mut cursor = tree.walk();
    loop {
        cancellation.check()?;
        if result.visited == maximum {
            result.exhausted = true;
            return Ok(result);
        }
        result.visited += 1;
        let node = cursor.node();
        // The shared JavaScript family deliberately uses TSX. This bounded
        // positive subset excludes its TS/JSX extensions instead of assuming
        // every native-clean tree is a valid default Svelte script.
        if node.is_error()
            || node.is_missing()
            || matches!(
                node.kind(),
                "type"
                    | "declare"
                    | "abstract"
                    | "readonly"
                    | "override"
                    | "public"
                    | "private"
                    | "protected"
                    | "implements"
            )
            || (matches!(node.kind(), "!" | "?")
                && node.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "field_definition" | "public_field_definition"
                    )
                }))
            || (node.kind() == "required_parameter"
                && ["name", "pattern"].iter().any(|field| {
                    node.child_by_field_name(field)
                        .is_some_and(|pattern| pattern.kind() == "this")
                }))
            || (node.is_named()
                && !matches!(
                    node.kind(),
                    "program"
                        | "comment"
                        | "hash_bang_line"
                        | "identifier"
                        | "property_identifier"
                        | "statement_identifier"
                        | "shorthand_property_identifier"
                        | "shorthand_property_identifier_pattern"
                        | "function_declaration"
                        | "generator_function_declaration"
                        | "function_expression"
                        | "generator_function"
                        | "arrow_function"
                        | "formal_parameters"
                        | "required_parameter"
                        | "statement_block"
                        | "return_statement"
                        | "expression_statement"
                        | "empty_statement"
                        | "lexical_declaration"
                        | "variable_declaration"
                        | "variable_declarator"
                        | "export_statement"
                        | "import_statement"
                        | "import_clause"
                        | "named_imports"
                        | "import_specifier"
                        | "namespace_import"
                        | "export_clause"
                        | "export_specifier"
                        | "number"
                        | "string"
                        | "string_fragment"
                        | "escape_sequence"
                        | "true"
                        | "false"
                        | "null"
                        | "undefined"
                        | "call_expression"
                        | "arguments"
                        | "member_expression"
                        | "subscript_expression"
                        | "new_expression"
                        | "binary_expression"
                        | "unary_expression"
                        | "update_expression"
                        | "assignment_expression"
                        | "augmented_assignment_expression"
                        | "parenthesized_expression"
                        | "ternary_expression"
                        | "sequence_expression"
                        | "await_expression"
                        | "yield_expression"
                        | "object"
                        | "array"
                        | "pair"
                        | "spread_element"
                        | "rest_pattern"
                        | "assignment_pattern"
                        | "object_pattern"
                        | "array_pattern"
                        | "pair_pattern"
                        | "computed_property_name"
                        | "template_string"
                        | "template_substitution"
                        | "regex"
                        | "regex_pattern"
                        | "regex_flags"
                        | "if_statement"
                        | "else_clause"
                        | "for_statement"
                        | "for_in_statement"
                        | "while_statement"
                        | "do_statement"
                        | "break_statement"
                        | "continue_statement"
                        | "switch_statement"
                        | "switch_body"
                        | "switch_case"
                        | "switch_default"
                        | "throw_statement"
                        | "try_statement"
                        | "catch_clause"
                        | "finally_clause"
                        | "debugger_statement"
                        | "labeled_statement"
                        | "this"
                        | "super"
                        | "meta_property"
                        | "class_declaration"
                        | "class"
                        | "class_body"
                        | "method_definition"
                        | "class_heritage"
                        | "extends_clause"
                        | "field_definition"
                        | "public_field_definition"
                        | "private_property_identifier"
                ))
        {
            return Ok(result);
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                result.admitted = true;
                return Ok(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(source: &[u8], family: GrammarFamily) -> Tree {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language_for(family)).unwrap();
        parser.parse(source, None).unwrap()
    }

    fn route(source: &[u8]) -> Vec<Option<&'static str>> {
        let tree = tree(source, GrammarFamily::Svelte);
        assert!(
            !tree.root_node().has_error(),
            "routing witness must be native-clean"
        );
        let mut cursor = tree.walk();
        let mut results = Vec::new();
        loop {
            if cursor.node().kind() == "raw_text" {
                results.push(body_language(cursor.node(), source, &Cancellation::new()).unwrap());
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return results;
                }
            }
        }
    }

    #[test]
    fn literal_top_level_script_and_style_routes_are_distinct() {
        assert_eq!(route(b"<script>const value = 1;</script><script lang='ts' context='module'>export const typed: string = 'ok';</script><style>.card { color: red; }</style>"), vec![Some("javascript"), Some("typescript"), Some("css")]);
        assert_eq!(route(b"<script module lang=typescript>export const typed: string = 'ok';</script><style lang=css>.card { color: red; }</style>"), vec![Some("typescript"), Some("css")]);
    }

    #[test]
    fn dynamic_conflicting_preprocessed_and_nested_bodies_remain_unrouted() {
        for source in [
            "<script lang={kind}>function hidden() {}</script>",
            "<script lang='ts' lang='js'>function hidden() {}</script>",
            "<script type='application/json'>function hidden() {}</script>",
            "<script src='remote.js'>function hidden() {}</script>",
            "<script {...props}>function hidden() {}</script>",
            "<script lang='t&#115;'>function hidden() {}</script>",
            "<script module context='module'>function hidden() {}</script>",
            "<div><script>function hidden() {}</script></div>",
            "<style lang='scss'>.hidden { color: red; }</style>",
            "<style type={kind}>.hidden { color: red; }</style>",
        ] {
            assert_eq!(route(source.as_bytes()), vec![None], "{source}");
        }
    }

    #[test]
    fn native_clean_tsx_cannot_donate_default_javascript_declarations() {
        for source in [
            b"const typed: string = 'no';".as_slice(),
            b"const node = <Panel />;",
            b"interface Owner { value: string }",
            b"const value = item as string;",
            b"function hidden(this) {}",
        ] {
            let tree = tree(source, GrammarFamily::JavaScript);
            assert!(
                !tree.root_node().has_error(),
                "negative must prove TSX overacceptance"
            );
            assert!(
                !javascript_body(&tree, 16_384, &Cancellation::new())
                    .unwrap()
                    .admitted
            );
        }
        let source = b"export let title; function choose(value) { return value; } function openInEditor() { fetch('./__open-in-editor?file=src/main.svelte'); }";
        let tree = tree(source, GrammarFamily::JavaScript);
        assert!(!tree.root_node().has_error());
        assert!(
            javascript_body(&tree, 16_384, &Cancellation::new())
                .unwrap()
                .admitted
        );
        let check = javascript_body(&tree, 1, &Cancellation::new()).unwrap();
        assert!(!check.admitted && check.exhausted);
        assert_eq!(check.visited, 1);
    }
}
