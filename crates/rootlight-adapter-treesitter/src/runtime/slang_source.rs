//! Bind each Slang source frame to its actual reviewed native backend.
//! Omitted lexical trivia certifies raw extent without rewriting native bounds.

use std::ops::Range;

use tree_sitter::Node;

use crate::registry::{GrammarFamily, language_for};

pub(crate) const FRONTEND_POLICY: &str = "slang-native-written/1;preferred=slang-0.3.1;compat=owned-version450-glsl-0.2.0;whole-frame=certified-trivia;edited-trees=fresh;bindings-and-calls=unavailable";

/// Exact native grammar identity, independently of the declared Slang language.
pub(crate) fn native_family(root: Node<'_>) -> Option<GrammarFamily> {
    let actual = root.language();
    if *actual == language_for(GrammarFamily::Slang) {
        Some(GrammarFamily::Slang)
    } else if *actual == language_for(GrammarFamily::Glsl) {
        Some(GrammarFamily::Glsl)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) backend: GrammarFamily,
    pub(crate) native: Range<usize>,
    pub(crate) prefix: Range<usize>,
    pub(crate) suffix: Range<usize>,
}

fn ascii_trivia(raw: &[u8]) -> bool {
    raw.iter()
        .all(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
}

fn trivia(source: &[u8], native: Range<usize>) -> Option<(Range<usize>, Range<usize>)> {
    if native.start > native.end {
        return None;
    }
    let prefix = source.get(..native.start)?;
    let suffix = source.get(native.end..)?;
    if !ascii_trivia(prefix.strip_prefix(b"\xef\xbb\xbf").unwrap_or(prefix))
        || !ascii_trivia(suffix)
    {
        return None;
    }
    Some((0..native.start, native.end..source.len()))
}

/// Require a clean, complete, exact native frame and independently checked trivia.
pub(crate) fn certify(root: Node<'_>, source: &[u8], complete: bool) -> Option<Frame> {
    if !complete
        || root.kind() != "translation_unit"
        || root.has_error()
        || root.is_missing()
        || std::str::from_utf8(source).is_err()
    {
        return None;
    }
    let backend = native_family(root)?;
    if backend == GrammarFamily::Glsl && !compatibility_marker(root, source) {
        return None;
    }
    let native = root.byte_range();
    let (prefix, suffix) = trivia(source, native.clone())?;
    Some(Frame {
        backend,
        native,
        prefix,
        suffix,
    })
}

fn compatibility_marker(root: Node<'_>, source: &[u8]) -> bool {
    // All reviewed GLSL-compatible sources write an owned version450 directive.
    // A comment/string or a conditional directive cannot certify this dialect.
    for index in 0..16 {
        let Some(node) = root.named_child(index) else {
            return false;
        };
        if matches!(node.kind(), "comment" | "preproc_def") {
            continue;
        }
        if node.kind() != "preproc_call" || node.has_error() {
            return false;
        }
        let Some(directive) = node.child_by_field_name("directive") else {
            return false;
        };
        let Some(argument) = node.child_by_field_name("argument") else {
            return false;
        };
        return directive.kind() == "preproc_directive"
            && argument.kind() == "preproc_arg"
            && source.get(directive.byte_range()) == Some(b"#version".as_slice())
            && source
                .get(argument.byte_range())
                .is_some_and(|raw| raw.trim_ascii() == b"450");
    }
    false
}

impl Frame {
    pub(crate) const fn module_label(&self) -> &'static str {
        if matches!(self.backend, GrammarFamily::Slang) {
            "slang.native_slang.file"
        } else {
            "slang.native_glsl.file"
        }
    }

    pub(crate) const fn root_context_label(&self) -> &'static str {
        if matches!(self.backend, GrammarFamily::Slang) {
            "slang.native_slang.root_context"
        } else {
            "slang.native_glsl.root_context"
        }
    }

    pub(crate) const fn function_context_label(&self) -> &'static str {
        if matches!(self.backend, GrammarFamily::Slang) {
            "slang.native_slang.function_context"
        } else {
            "slang.native_glsl.function_context"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_trivia_is_explicit_and_rejects_hidden_code_or_displaced_bom() {
        assert_eq!(trivia(b"\xef\xbb\xbf\r\nX \n", 5..6), Some((0..5, 6..8)));
        for (source, bounds) in [
            (b"badX".as_slice(), 3..4),
            (b"Xbad".as_slice(), 0..1),
            (b"\xc2\xa0X".as_slice(), 2..3),
            (b" \xef\xbb\xbfX".as_slice(), 4..5),
        ] {
            assert!(trivia(source, bounds).is_none());
        }
        assert!(trivia(b"X", Range { start: 1, end: 0 }).is_none());
        assert!(trivia(b"X", 0..2).is_none());
    }
}
