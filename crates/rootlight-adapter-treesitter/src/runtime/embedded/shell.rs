//! Index authored shell bodies in container build and lifecycle settings.

use std::collections::HashMap;

use super::*;

impl TreeSitterProvider {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn extract_devcontainer_shell(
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
        if !request.included_ranges().is_empty() || !traversal.fully_traversed {
            return Ok(limited);
        }
        let root = tree.root_node();
        let mut cursor = root.walk();
        let Some(object) = root
            .named_children(&mut cursor)
            .find(|node| node.kind() == "object")
        else {
            return Ok(limited);
        };
        let maximum = request
            .limits()
            .max_embedded_ranges()
            .min(self.config.max_included_ranges());
        let mut used = 0;
        let bytes = source.as_bytes();
        let mut cursor = object.walk();
        for pair in object.named_children(&mut cursor) {
            cancellation.check()?;
            if pair.kind() != "pair" || pair.has_error() {
                continue;
            }
            let (Some(key), Some(value)) = (
                pair.child_by_field_name("key"),
                pair.child_by_field_name("value"),
            ) else {
                continue;
            };
            if value.kind() != "string"
                || !matches!(
                    &bytes[key.byte_range()],
                    b"\"initializeCommand\""
                        | b"\"onCreateCommand\""
                        | b"\"updateContentCommand\""
                        | b"\"postCreateCommand\""
                        | b"\"postStartCommand\""
                        | b"\"postAttachCommand\""
                )
            {
                continue;
            }
            let start = value.start_byte().saturating_add(1);
            let end = value.end_byte().saturating_sub(1);
            // String escapes need a projection before their shell tokens have physical ranges.
            if !bytes
                .get(start..end)
                .is_some_and(|body| !body.is_empty() && !body.contains(&b'\\'))
            {
                continue;
            }
            if used >= maximum {
                limited.context = true;
                break;
            }
            used += 1;
            limited.merge(self.extract_embedded_shell_body(
                start..end,
                request,
                source,
                bytes,
                traversal,
                candidates,
                max_facts,
                cancellation,
            )?);
        }
        Ok(limited)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn extract_docker_shell(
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
        if !request.included_ranges().is_empty() || !traversal.fully_traversed {
            return Ok(limited);
        }
        let maximum = request
            .limits()
            .max_embedded_ranges()
            .min(self.config.max_included_ranges());
        let mut used = 0;
        let mut prior = HashMap::new();
        let mut alias = None;
        let mut accepts_posix = false;
        let bytes = source.as_bytes();
        let root = tree.root_node();
        let mut cursor = root.walk();
        for instruction in root.named_children(&mut cursor) {
            cancellation.check()?;
            let mut first = instruction.walk();
            match instruction.kind() {
                "from_instruction" => {
                    if let Some(name) = alias {
                        prior
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        prior.insert(name, accepts_posix);
                    }
                    alias = instruction
                        .child_by_field_name("as")
                        .map(|name| stage_key(&bytes[name.byte_range()]))
                        .transpose()?;
                    let mut children = instruction.named_children(&mut first);
                    let mut supported_platform = true;
                    let mut base = None;
                    for child in &mut children {
                        cancellation.check()?;
                        if child.kind() == "param"
                            && bytes[child.byte_range()].starts_with(b"--platform=windows")
                        {
                            supported_platform = false;
                        } else if child.kind() == "image_spec" {
                            base = Some(&bytes[child.byte_range()]);
                        }
                    }
                    // Shell-form syntax can be parsed independently of image command lookup.
                    accepts_posix = if let Some(base) =
                        base.filter(|_| supported_platform && !instruction.has_error())
                    {
                        prior.get(&stage_key(base)?).copied().unwrap_or(true)
                    } else {
                        false
                    };
                }
                "shell_instruction" => {
                    accepts_posix = instruction
                        .named_children(&mut first)
                        .find(|node| node.kind() == "json_string_array")
                        .is_some_and(|array| explicit_posix_shell(array, bytes));
                }
                "run_instruction" if accepts_posix && !instruction.has_error() => {
                    let mut body = None;
                    let mut has_heredoc = false;
                    for child in instruction.named_children(&mut first) {
                        cancellation.check()?;
                        if child.kind() == "shell_command" {
                            body = Some(child.byte_range());
                        } else if child.kind() == "heredoc_block" {
                            has_heredoc = true;
                        }
                    }
                    let Some(body) = body.filter(|_| !has_heredoc) else {
                        continue;
                    };
                    if used >= maximum {
                        limited.context = true;
                        break;
                    }
                    used += 1;
                    limited.merge(self.extract_embedded_shell_body(
                        body,
                        request,
                        source,
                        bytes,
                        traversal,
                        candidates,
                        max_facts,
                        cancellation,
                    )?);
                }
                _ => {}
            }
        }
        Ok(limited)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn extract_embedded_shell_body(
        &self,
        body: std::ops::Range<usize>,
        request: &ParseRequest<'_>,
        source: &NativeSourceView<'_>,
        authored: &[u8],
        traversal: &mut TraversalReport,
        candidates: &mut Vec<QueryCandidate>,
        max_facts: Option<usize>,
        cancellation: &Cancellation,
    ) -> Result<EmbeddedExtractionLimits, AdapterError> {
        let remaining = request
            .limits()
            .max_syntax_nodes()
            .saturating_sub(traversal.processed_nodes);
        if remaining == 0 {
            return Ok(EmbeddedExtractionLimits {
                context: true,
                partition: false,
            });
        }
        let language =
            LanguageId::new("bash").map_err(|_| provider_failure("embedded-shell-language"))?;
        let limits = embedded_limits(request.limits(), remaining)?;
        let physical = source_ref_for_projected_span(
            request.source().source_ref(),
            source,
            body.start,
            body.end,
        )?;
        let child_request = ParseRequest::new(
            request.source().clone(),
            language.clone(),
            request.encoding().clone(),
            vec![IncludedRange::new(physical.span(), language)],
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
        let depth = child.traversal.max_depth.saturating_add(3);
        let max_depth = request
            .limits()
            .max_syntax_depth()
            .min(self.config.max_syntax_depth());
        if !child.traversal.fully_traversed || depth > max_depth {
            return Ok(EmbeddedExtractionLimits {
                context: true,
                partition: false,
            });
        }
        traversal.max_depth = traversal.max_depth.max(depth);
        if let Some(diagnostic) = child.traversal.primary_diagnostic {
            traversal.primary_diagnostic.get_or_insert(diagnostic);
            traversal.skipped_regions = traversal
                .skipped_regions
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
            traversal.coverage = CoverageStatus::Unknown;
            return Ok(EmbeddedExtractionLimits::default());
        }
        let mut rows = Vec::new();
        rows.try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        rows.push(QueryCandidate {
            start: body.start,
            end: body.end,
            role: StructuralRole::Module,
            syntax: "bash.embedded_body",
            required: false,
            native_depth: 2,
        });
        let mut cursor = child.tree.walk();
        loop {
            cancellation.check()?;
            let node = cursor.node();
            if node.kind() == "command"
                && let Some(head) = node
                    .child_by_field_name("name")
                    .filter(|name| name.named_child_count() == 1)
                    .and_then(|name| name.named_child(0))
                    .filter(|name| name.kind() == "word")
                && head.start_byte() >= body.start
                && head.end_byte() <= body.end
                && source
                    .as_bytes()
                    .get(head.byte_range())
                    .is_some_and(|text| {
                        !text.is_empty()
                            && authored.get(head.byte_range()) == Some(text)
                            && text.iter().all(|byte| {
                                !byte.is_ascii_whitespace()
                                    && !byte.is_ascii_control()
                                    && !b"'\"\\$`".contains(byte)
                            })
                    })
            {
                rows.try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                rows.push(QueryCandidate {
                    start: head.start_byte(),
                    end: head.end_byte(),
                    role: StructuralRole::Call,
                    syntax: "bash.embedded_call",
                    required: false,
                    native_depth: cursor.depth() as usize + 3,
                });
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    if max_facts
                        .is_some_and(|limit| rows.len() > limit.saturating_sub(candidates.len()))
                    {
                        return Ok(EmbeddedExtractionLimits {
                            context: false,
                            partition: true,
                        });
                    }
                    try_reserve_cancellable(
                        candidates,
                        rows.len(),
                        cancellation,
                        "embedded-shell-candidates",
                    )?;
                    candidates.extend(rows);
                    return Ok(EmbeddedExtractionLimits::default());
                }
            }
        }
    }
}

fn stage_key(source: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let mut key = Vec::new();
    key.try_reserve_exact(source.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    key.extend(source.iter().map(u8::to_ascii_lowercase));
    Ok(key)
}

pub(super) fn is_devcontainer_configuration(path: &str) -> bool {
    if path == ".devcontainer.json" {
        return true;
    }
    let Some(relative) = path.strip_prefix(".devcontainer/") else {
        return false;
    };
    relative == "devcontainer.json"
        || relative
            .split_once('/')
            .is_some_and(|(directory, name)| !directory.is_empty() && name == "devcontainer.json")
}

fn explicit_posix_shell(array: Node<'_>, source: &[u8]) -> bool {
    let argument = |index| {
        let token = array
            .named_child(index)
            .filter(|token| token.kind() == "json_string")?;
        serde_json::from_slice::<String>(source.get(token.byte_range())?).ok()
    };
    let count = array.named_child_count();
    count >= 2
        && argument(0).is_some_and(|program| {
            matches!(
                program.rsplit('/').next(),
                Some("bash" | "sh" | "dash" | "ash")
            )
        })
        && u32::try_from(count - 1)
            .ok()
            .and_then(argument)
            .is_some_and(|option| option == "-c")
}
