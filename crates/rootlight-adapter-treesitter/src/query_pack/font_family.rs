//! Match literal font-family names to one written descriptor in the same stylesheet.
//! This describes source ownership only. Fonts, URLs and renderer selection are not evaluated.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use std::{collections::BTreeMap, ops::Range};
use tree_sitter::Node;

type Site = (usize, usize);
pub(super) struct Names {
    pub(super) declarations: Vec<Site>,
    pub(super) uses: Vec<Site>,
}

fn identifier(word: &str) -> bool {
    let mut bytes = word.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn reserved(word: &str) -> bool {
    matches!(
        word,
        "initial"
            | "inherit"
            | "unset"
            | "revert"
            | "revert-layer"
            | "revert-rule"
            | "default"
            | "serif"
            | "sans-serif"
            | "monospace"
            | "cursive"
            | "fantasy"
            | "system-ui"
            | "ui-serif"
            | "ui-sans-serif"
            | "ui-monospace"
            | "ui-rounded"
            | "emoji"
            | "math"
            | "fangsong"
            | "caption"
            | "icon"
            | "menu"
            | "message-box"
            | "small-caption"
            | "status-bar"
    )
}

fn name(text: &str, range: Range<usize>) -> Option<(String, Site)> {
    let raw = text.get(range.clone())?;
    let value = raw.trim_ascii();
    let leading = raw.len() - raw.trim_ascii_start().len();
    let start = range.start + leading;
    let quoted = value.starts_with(['\'', '"']);
    let key = if quoted {
        if value.len() < 3 || value.as_bytes().last() != value.as_bytes().first() {
            return None;
        }
        &value[1..value.len() - 1]
    } else {
        value
    };
    // Omit escaped, multi-word, non-ASCII and generic names from this literal proof.
    if !identifier(key) || !quoted && reserved(&key.to_ascii_lowercase()) {
        return None;
    }
    let begin = start + usize::from(quoted);
    Some((key.to_ascii_lowercase(), (begin, begin + key.len())))
}

fn numeric(value: &str, require_unit: bool) -> bool {
    let split = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    let (digits, unit) = value.split_at(split);
    if digits.is_empty()
        || digits.ends_with('.')
        || digits.bytes().filter(|&b| b == b'.').count() > 1
    {
        return false;
    }
    match unit {
        "px" | "pt" | "pc" | "em" | "rem" | "ex" | "ch" | "cm" | "mm" | "in" | "%" => true,
        "" => !require_unit || digits.bytes().all(|b| b == b'0' || b == b'.'),
        _ => false,
    }
}

fn family_start(value: &str) -> Option<usize> {
    let mut count = 0;
    for token in value.split_ascii_whitespace() {
        let offset = token.as_ptr() as usize - value.as_ptr() as usize;
        let end = offset + token.len();
        if token.eq_ignore_ascii_case("normal") && count < 4 {
            count += 1;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let (size, line) = lower
            .split_once('/')
            .map_or((lower.as_str(), None), |(size, line)| (size, Some(line)));
        if !numeric(size, true) || line.is_some_and(|s| s != "normal" && !numeric(s, false)) {
            return None;
        }
        return Some(end);
    }
    None
}

fn descriptor_value<'a>(node: Node<'_>, text: &'a str) -> Option<(&'a str, Range<usize>)> {
    let property = node.named_child(0)?;
    if property.kind() != "property_name" || node.child(1)?.kind() != ":" {
        return None;
    }
    let mut end = node.end_byte();
    if text.as_bytes().get(end.checked_sub(1)?) == Some(&b';') {
        end -= 1;
    }
    Some((
        text.get(property.byte_range())?,
        node.child(1)?.end_byte()..end,
    ))
}

fn font_face<'tree>(node: Node<'tree>, text: &str) -> bool {
    node.kind() == "at_rule"
        && node
            .named_child(0)
            .and_then(|k| text.get(k.byte_range()))
            .is_some_and(|k| k.eq_ignore_ascii_case("@font-face"))
}

/// Traverse the parsed stylesheet once. Ambiguous descriptors and unknown descriptor spellings
/// withhold authority rather than choosing a possible matching font by source order.
pub(super) fn collect(
    root: Node<'_>,
    source: &[u8],
    limit: usize,
    cancel: &Cancellation,
) -> Result<Option<Names>, AdapterError> {
    let Ok(text) = std::str::from_utf8(source) else {
        return Ok(None);
    };
    if root.kind() != "stylesheet"
        || root.has_error()
        || root.is_missing()
        || root.end_byte() != source.len()
    {
        return Ok(None);
    }
    let mut available = BTreeMap::<String, Option<Site>>::new();
    let mut faces = BTreeMap::new();
    let mut uses = Vec::new();
    let mut work = limit;
    let mut cursor = root.walk();
    'tree: loop {
        cancel.check()?;
        if work == 0 {
            return Ok(None);
        }
        work -= 1;
        let node = cursor.node();
        if node.kind() == "at_rule"
            && node
                .named_child(0)
                .and_then(|k| text.get(k.byte_range()))
                .is_some_and(|k| k.contains('\\'))
        {
            return Ok(None);
        }
        if node.kind() == "declaration"
            && let Some((property, value)) = descriptor_value(node, text)
            && let Some(parent) = node
                .parent()
                .filter(|p| p.kind() == "block")
                .and_then(|p| p.parent())
        {
            if font_face(parent, text) {
                if property.contains('\\') {
                    return Ok(None);
                }
                if property.eq_ignore_ascii_case("font-family") {
                    let Some((family, span)) = name(text, value) else {
                        return Ok(None);
                    };
                    let previous = faces.insert(parent.id(), family.clone());
                    let unambiguous = previous.is_none() && parent.parent() == Some(root);
                    if let Some(old) = previous {
                        available.insert(old, None);
                    }
                    available
                        .entry(family)
                        .and_modify(|e| *e = None)
                        .or_insert(unambiguous.then_some(span));
                }
            } else if parent.kind() == "rule_set"
                && (property.eq_ignore_ascii_case("font-family")
                    || property.eq_ignore_ascii_case("font"))
            {
                let raw = &text[value.clone()];
                if !raw.contains(['\\', '(', ')', '/']) || property.eq_ignore_ascii_case("font") {
                    let start = if property.eq_ignore_ascii_case("font") {
                        family_start(raw)
                    } else {
                        Some(0)
                    };
                    if let Some(start) = start {
                        // This proof admits a single literal family. Lists and system shorthands retain ordinary syntax.
                        if let Some(item) = name(text, value.start + start..value.end) {
                            uses.push(item);
                        }
                    }
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                break 'tree;
            }
        }
    }
    let mut declarations = Vec::new();
    let mut selected = Vec::new();
    for (family, span) in uses {
        cancel.check()?;
        if let Some(Some(declaration)) = available.get(&family) {
            declarations.push(*declaration);
            selected.push(span);
        }
    }
    declarations.sort_unstable();
    declarations.dedup();
    Ok(Some(Names {
        declarations,
        uses: selected,
    }))
}
