//! Find and project authored shell commands in GitHub Actions workflow steps.

use super::*;

pub(super) fn is_workflow(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|name| {
        !name.contains('/') && (name.ends_with(".yml") || name.ends_with(".yaml"))
    })
}

impl TreeSitterProvider {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn extract_workflow_shells(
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
        let bytes = source.as_bytes();
        let Some(workflow) = unwrap_node(tree.root_node()) else {
            return Ok(limited);
        };
        let Some(jobs) = mapping_value(workflow, b"jobs", bytes, cancellation)?.flatten() else {
            return Ok(limited);
        };
        let defaults = default_shell(workflow, bytes, cancellation)?;
        let maximum = request
            .limits()
            .max_embedded_ranges()
            .min(self.config.max_included_ranges());
        let mut used = 0;
        let mut job_cursor = jobs.walk();
        'workflow: for job in jobs.named_children(&mut job_cursor) {
            cancellation.check()?;
            let Some(job) = job.child_by_field_name("value").and_then(unwrap_node) else {
                continue;
            };
            let Some(steps) = mapping_value(job, b"steps", bytes, cancellation)?
                .flatten()
                .filter(|steps| steps.kind() == "block_sequence")
            else {
                continue;
            };
            let shell = default_shell(job, bytes, cancellation)?.or(defaults);
            let linux_or_macos = mapping_value(job, b"runs-on", bytes, cancellation)?
                .flatten()
                .and_then(|runner| scalar(runner, bytes))
                .is_some_and(|runner| {
                    runner.starts_with(b"ubuntu-") || runner.starts_with(b"macos-")
                });
            let mut step_cursor = steps.walk();
            for step in steps
                .named_children(&mut step_cursor)
                .filter_map(unwrap_node)
            {
                cancellation.check()?;
                let Some(run) = mapping_value(step, b"run", bytes, cancellation)?.flatten() else {
                    continue;
                };
                if !match mapping_value(step, b"shell", bytes, cancellation)?.or(shell) {
                    Some(shell) => matches!(
                        shell.and_then(|node| scalar(node, bytes)),
                        Some(b"bash" | b"sh")
                    ),
                    None => linux_or_macos,
                } {
                    continue;
                }
                let Some((body, fold)) = shell_body(run, bytes) else {
                    continue;
                };
                if used >= maximum {
                    limited.context = true;
                    break 'workflow;
                }
                used += 1;
                let script = &bytes[body.clone()];
                let placeholders = script.windows(3).any(|window| window == b"${{");
                let projected;
                let parser_source = if fold || placeholders {
                    if !source.is_identity()
                        || bytes.len().saturating_add(source.owned_bytes())
                            > request.limits().max_reported_memory_bytes()
                    {
                        limited.context = true;
                        continue;
                    }
                    let mut copy = Vec::new();
                    copy.try_reserve_exact(bytes.len())
                        .map_err(|_| SinkError::AllocationFailed)?;
                    copy.extend_from_slice(bytes);
                    if !project_script(&mut copy[body.clone()], fold, cancellation)? {
                        continue;
                    }
                    projected = copy;
                    NativeSourceView::new_with_policy(
                        &projected,
                        request.encoding().as_str(),
                        source.line_ending_policy(),
                        request.limits().max_source_bytes(),
                        request
                            .limits()
                            .max_reported_memory_bytes()
                            .saturating_sub(projected.len()),
                        cancellation,
                    )?
                } else {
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
                    continue;
                };
                limited.merge(self.extract_embedded_shell_body(
                    body,
                    request,
                    &parser_source,
                    bytes,
                    traversal,
                    candidates,
                    max_facts,
                    cancellation,
                )?);
            }
        }
        Ok(limited)
    }
}

fn unwrap_node(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "stream" | "document" | "block_node" | "flow_node" | "block_sequence_item"
    ) {
        let mut cursor = node.walk();
        let mut children = node
            .named_children(&mut cursor)
            .filter(|child| child.kind() != "comment");
        let child = children.next()?;
        if children.next().is_some() {
            return None;
        }
        node = child;
    }
    Some(node)
}

fn scalar<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a [u8]> {
    let text = bytes.get(node.byte_range())?;
    match node.kind() {
        "plain_scalar" => Some(text),
        "double_quote_scalar" => text.strip_prefix(b"\"")?.strip_suffix(b"\""),
        "single_quote_scalar" => text.strip_prefix(b"'")?.strip_suffix(b"'"),
        _ => None,
    }
}

// An ambiguous written value blocks inherited defaults. The outer option tracks key presence.
fn mapping_value<'tree>(
    mapping: Node<'tree>,
    key: &[u8],
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Option<Node<'tree>>>, AdapterError> {
    let mut found = None;
    if mapping.kind() != "block_mapping" {
        return Ok(Some(None));
    }
    let mut cursor = mapping.walk();
    for pair in mapping.named_children(&mut cursor) {
        cancellation.check()?;
        if pair.kind() != "block_mapping_pair" {
            continue;
        }
        let authored = pair
            .child_by_field_name("key")
            .and_then(unwrap_node)
            .and_then(|node| scalar(node, bytes));
        if authored == Some(b"<<") || (authored == Some(key) && found.is_some()) {
            return Ok(Some(None));
        }
        if authored == Some(key) {
            found = Some(pair.child_by_field_name("value").and_then(unwrap_node));
        }
    }
    Ok(found)
}

fn default_shell<'tree>(
    mapping: Node<'tree>,
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Option<Node<'tree>>>, AdapterError> {
    let Some(defaults) = mapping_value(mapping, b"defaults", bytes, cancellation)? else {
        return Ok(None);
    };
    let Some(defaults) = defaults else {
        return Ok(Some(None));
    };
    let Some(run) = mapping_value(defaults, b"run", bytes, cancellation)? else {
        return Ok(None);
    };
    let Some(run) = run else {
        return Ok(Some(None));
    };
    mapping_value(run, b"shell", bytes, cancellation)
}

fn shell_body(node: Node<'_>, bytes: &[u8]) -> Option<(std::ops::Range<usize>, bool)> {
    let range = node.byte_range();
    let text = bytes.get(range.clone())?;
    match node.kind() {
        "block_scalar" if text.starts_with(b"|") => {
            let start = range.start + text.iter().position(|byte| *byte == b'\n')? + 1;
            (start < range.end).then_some((start..range.end, false))
        }
        "plain_scalar" if !text.contains(&b'\n') => Some((range, false)),
        "plain_scalar"
            if text.split(|byte| *byte == b'\n').all(|line| {
                !line.trim_ascii().is_empty() && !line.trim_ascii_start().starts_with(b"#")
            }) =>
        {
            Some((range, true))
        }
        _ => None,
    }
}

fn project_script(
    script: &mut [u8],
    fold: bool,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut index = 0;
    while index < script.len() {
        cancellation.check()?;
        if script[index..].starts_with(b"${{") {
            let start = index;
            index += 3;
            let mut quoted = false;
            while index < script.len() {
                cancellation.check()?;
                if !quoted && script[index..].starts_with(b"}}") {
                    break;
                }
                if script[index] == b'\'' {
                    quoted = !quoted;
                }
                index += 1;
            }
            if index == script.len() {
                return Ok(false);
            }
            index += 2;
            script[start..index].fill(b'x');
        } else {
            if fold && matches!(script[index], b'\n' | b'\r') {
                script[index] = b' ';
            }
            index += 1;
        }
    }
    Ok(true)
}
