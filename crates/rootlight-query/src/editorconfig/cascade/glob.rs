//! Translate EditorConfig path globs to the vendored linear-time regex engine.
//! The path scope and numeric intervals are specific to EditorConfig.

use regex::{Regex, RegexBuilder};
use std::fmt::Write as _;

const MAX_NESTING: usize = 16;
const MAX_PATTERN_BYTES: usize = 1024 * 4;
const MAX_REGEX_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Error {
    Invalid,
    Limit,
}

#[derive(Debug)]
pub(super) struct Glob(Option<Regex>);

impl Glob {
    pub(super) fn compile(pattern: &str) -> Result<Self, Error> {
        if pattern.len() > MAX_PATTERN_BYTES || pattern.chars().count() > 1024 {
            return Err(Error::Limit);
        }
        if pattern.ends_with('/') || pattern.is_empty() {
            return Ok(Self(None));
        }
        let mut anchored = pattern.starts_with('/');
        let mut body = String::new();
        let pattern = pattern.strip_prefix('/').unwrap_or(pattern);
        if let Some(tail) = pattern.strip_prefix("**/") {
            anchored = true;
            body.push_str("(?:.*/)?");
            translate(tail, 0, &mut anchored, &mut body)?;
        } else {
            translate(pattern, 0, &mut anchored, &mut body)?;
        }
        let prefix = if anchored { "" } else { "(?:.*/)?" };
        let compiled = RegexBuilder::new(&format!(r"\A{prefix}(?:{body})\z"))
            .dot_matches_new_line(true)
            .size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|error| match error {
                regex::Error::CompiledTooBig(_) => Error::Limit,
                _ => Error::Invalid,
            })?;
        Ok(Self(Some(compiled)))
    }

    pub(super) fn matches(&self, path: &str) -> bool {
        self.0
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(path))
    }
}

fn translate(
    mut input: &str,
    depth: usize,
    anchored: &mut bool,
    output: &mut String,
) -> Result<(), Error> {
    if depth > MAX_NESTING {
        return Err(Error::Limit);
    }
    while let Some((ch, rest)) = split_first(input) {
        input = rest;
        match ch {
            '\\' => {
                if let Some((literal, tail)) = split_first(rest) {
                    *anchored |= literal == '/';
                    push_literal(output, literal);
                    input = tail;
                } else {
                    push_literal(output, '\\');
                }
            }
            '*' => {
                if let Some(tail) = rest.strip_prefix('*') {
                    output.push_str(".*");
                    input = tail;
                } else {
                    output.push_str("[^/]*");
                }
            }
            '?' => output.push_str("[^/]"),
            '/' => {
                *anchored = true;
                if let Some(tail) = rest.strip_prefix("**/") {
                    output.push_str("/(?:.*/)?");
                    input = tail;
                } else {
                    output.push('/');
                }
            }
            '[' => {
                if let Some((contents, tail)) = split_class(rest) {
                    push_class(contents, output)?;
                    input = tail;
                } else {
                    push_literal(output, '[');
                }
            }
            '{' => {
                if let Some((arms, tail)) = split_alternatives(rest)? {
                    match arms.as_slice() {
                        [only] => {
                            if let Some(interval) = interval_regex(only)? {
                                output.push_str(&interval);
                            } else {
                                output.push_str(&regex::escape(&format!("{{{only}}}")));
                                *anchored |= only.contains('/');
                            }
                        }
                        _ => {
                            output.push_str("(?:");
                            for (index, arm) in arms.into_iter().enumerate() {
                                if index > 0 {
                                    output.push('|');
                                }
                                translate(arm, depth + 1, anchored, output)?;
                            }
                            output.push(')');
                        }
                    }
                    input = tail;
                } else {
                    push_literal(output, '{');
                }
            }
            literal => push_literal(output, literal),
        }
        if output.len() > MAX_REGEX_BYTES {
            return Err(Error::Limit);
        }
    }
    Ok(())
}

fn split_first(input: &str) -> Option<(char, &str)> {
    let ch = input.chars().next()?;
    Some((ch, input.get(ch.len_utf8()..)?))
}

fn push_literal(output: &mut String, ch: char) {
    output.push_str(&regex::escape(ch.encode_utf8(&mut [0; 4])));
}

fn split_class(input: &str) -> Option<(&str, &str)> {
    let mut chars = input.char_indices();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '\\' => {
                chars.next();
            }
            ']' if index > 0 && input.get(..index)? != "!" => {
                return Some((input.get(..index)?, input.get(index + 1..)?));
            }
            _ => {}
        }
    }
    None
}

fn push_class(contents: &str, output: &mut String) -> Result<(), Error> {
    if contents.contains('/') {
        output.push_str(&regex::escape(&format!("[{contents}]")));
        return Ok(());
    }
    let positive = !contents.starts_with('!');
    let contents = contents.strip_prefix('!').unwrap_or(contents);
    output.push_str(if positive { "[" } else { "[^" });
    let mut chars = contents.chars().peekable();
    let mut previous = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => push_literal(output, chars.next().ok_or(Error::Invalid)?),
            '-' if previous && chars.peek().is_some() => output.push('-'),
            literal => push_literal(output, literal),
        }
        previous = true;
    }
    output.push(']');
    Ok(())
}

fn split_alternatives(mut input: &str) -> Result<Option<(Vec<&str>, &str)>, Error> {
    let mut arms = Vec::new();
    let mut start = input;
    let mut nested = 0usize;
    while let Some((ch, tail)) = split_first(input) {
        let position = start.len() - input.len();
        input = tail;
        match ch {
            '\\' => {
                if let Some((_, rest)) = split_first(input) {
                    input = rest;
                }
            }
            '[' => {
                if let Some((_, rest)) = split_class(input) {
                    input = rest;
                }
            }
            '{' => {
                nested += 1;
                if nested > MAX_NESTING {
                    return Err(Error::Limit);
                }
            }
            '}' if nested == 0 => {
                arms.push(start.get(..position).ok_or(Error::Invalid)?);
                return Ok(Some((arms, input)));
            }
            '}' => nested -= 1,
            ',' if nested == 0 => {
                arms.push(start.get(..position).ok_or(Error::Invalid)?);
                start = input;
            }
            _ => {}
        }
    }
    if arms.is_empty() && nested == 0 {
        Ok(None)
    } else {
        Err(Error::Invalid)
    }
}

fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn interval_regex(text: &str) -> Result<Option<String>, Error> {
    let Some((start, end)) = text.split_once("..") else {
        return Ok(None);
    };
    if !is_integer(start) || !is_integer(end) {
        return Ok(None);
    }
    let lower = start.parse::<i64>().map_err(|_| Error::Limit)?;
    let upper = end.parse::<i64>().map_err(|_| Error::Limit)?;
    if lower >= upper {
        return Err(Error::Invalid);
    }
    let mut arms = Vec::new();
    if lower < 0 {
        let unsigned = unsigned_interval(upper.min(-1).unsigned_abs(), lower.unsigned_abs());
        arms.push(format!("-(?:{unsigned})"));
    }
    if upper >= 0 {
        let unsigned = unsigned_interval(lower.max(0).unsigned_abs(), upper.unsigned_abs());
        arms.push(format!(r"\+?(?:{unsigned})"));
    }
    Ok(Some(format!("(?:{})", arms.join("|"))))
}

fn unsigned_interval(lower: u64, upper: u64) -> String {
    let lower = lower.to_string();
    let upper = upper.to_string();
    let mut arms = Vec::new();
    for width in lower.len()..=upper.len() {
        let mut first = if width == lower.len() {
            lower.clone()
        } else {
            "0".repeat(width)
        };
        if width > lower.len() {
            first.replace_range(..1, "1");
        }
        let last = if width == upper.len() {
            upper.clone()
        } else {
            "9".repeat(width)
        };
        arms.push(same_width(first.as_bytes(), last.as_bytes()));
    }
    arms.join("|")
}

fn same_width(lower: &[u8], upper: &[u8]) -> String {
    let prefix = lower
        .iter()
        .zip(upper)
        .take_while(|(left, right)| left == right)
        .count();
    let mut output: String = lower
        .iter()
        .take(prefix)
        .map(|&digit| char::from(digit))
        .collect();
    let (Some((&start, low_tail)), Some((&end, high_tail))) = (
        lower.get(prefix..).and_then(<[u8]>::split_first),
        upper.get(prefix..).and_then(<[u8]>::split_first),
    ) else {
        return output;
    };
    if start == b'0'
        && end == b'9'
        && low_tail.iter().all(|&d| d == b'0')
        && high_tail.iter().all(|&d| d == b'9')
    {
        return output + &digits(low_tail.len() + 1);
    }
    if low_tail.is_empty() {
        return output + &digit_range(start, end);
    }
    // The boundary digits constrain their suffixes. Digits between them admit every suffix.
    let mut arms = Vec::new();
    arms.push(format!(
        "{}{}",
        char::from(start),
        same_width(low_tail, &vec![b'9'; low_tail.len()])
    ));
    if start + 1 < end {
        arms.push(digit_range(start + 1, end - 1) + &digits(low_tail.len()));
    }
    arms.push(format!(
        "{}{}",
        char::from(end),
        same_width(&vec![b'0'; high_tail.len()], high_tail)
    ));
    let _ = write!(output, "(?:{})", arms.join("|"));
    output
}

fn digit_range(start: u8, end: u8) -> String {
    let first = char::from(start);
    if start == end {
        first.to_string()
    } else {
        format!("[{first}-{}]", char::from(end))
    }
}

fn digits(count: usize) -> String {
    if count == 0 {
        String::new()
    } else {
        format!("[0-9]{{{count}}}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editorconfig_matches_case_depth_separators_and_unicode_scalars() {
        for (pattern, yes, no) in [
            (
                "*.md",
                &[("src/nested/x.md"), ".md"][..],
                &["src/x.MD", "src/x.md/x"][..],
            ),
            ("/src/*.rs", &["src/r.rs"], &["x/src/r.rs", "src/x/r.rs"]),
            ("src/*.rs", &["src/r.rs"], &["x/src/r.rs", "src/x/r.rs"]),
            (
                "a**z.c",
                &["a/z.c", "amz.c", "q/a/b/z.c"],
                &["a/z.C", "az/z.c/x"],
            ),
            ("b/**z.c", &["b/z.c", "b/a/z.c"], &["bz.c", "a/b/z.c"]),
            ("c**/z.c", &["c/z.c", "cm/n/z.c"], &["cz.c", "cy/z.c/a"]),
            ("d/**/z.c", &["d/z.c", "d/a/b/z.c"], &["dz.c", "d/za.c"]),
            ("**/z.c", &["z.c", "a/z.c"], &["za.c", "a/Z.c"]),
            ("a?.txt", &["a雪.txt", "dir/a🙂.txt"], &["a.txt", "a//.txt"]),
            ("docs/", &[][..], &["docs", "docs/readme"]),
        ] {
            let compiled = Glob::compile(pattern).unwrap();
            for candidate in yes {
                assert!(compiled.matches(candidate), "{pattern} missed {candidate}");
            }
            for candidate in no {
                assert!(
                    !compiled.matches(candidate),
                    "{pattern} invented {candidate}"
                );
            }
        }
    }

    #[test]
    fn editorconfig_alternatives_classes_and_literal_special_characters_use_exact_geometry() {
        for (pattern, yes, no) in [
            (
                r"{a\,b,{c,d}}.txt",
                &["a,b.txt", "c.txt", "d.txt"][..],
                &["a.txt", "a,b.TXT"][..],
            ),
            ("{single}.txt", &["{single}.txt"], &["single.txt", ".txt"]),
            (
                "a{,b,c}.txt",
                &["a.txt", "ab.txt", "ac.txt"],
                &["a,.txt", "abc.txt"],
            ),
            (
                "x[!ab].rs",
                &["xc.rs", "xé.rs", "x/.rs"],
                &["xa.rs", "xb.rs"],
            ),
            (r"x[d-g\]].rs", &["xf.rs", "x].rs"], &["x-.rs", "xh.rs"]),
            ("x[*{a}].rs", &["x*.rs", "x{.rs"], &["x].rs", "x.rs"]),
            (
                "ab[e/]cd.i",
                &["ab[e/]cd.i", "nested/ab[e/]cd.i"],
                &["ab/cd.i", "abecd.i"],
            ),
            (r"my\*.txt", &["my*.txt"], &["my1.txt", "my.txt"]),
        ] {
            let compiled = Glob::compile(pattern).unwrap();
            for candidate in yes {
                assert!(compiled.matches(candidate), "{pattern} missed {candidate}");
            }
            for candidate in no {
                assert!(
                    !compiled.matches(candidate),
                    "{pattern} invented {candidate}"
                );
            }
        }
    }

    #[test]
    fn numeric_intervals_cover_exact_boundaries_without_leading_zero_aliases() {
        let range = Glob::compile("file{-31..120}.txt").unwrap();
        for candidate in -150..=150 {
            assert_eq!(
                range.matches(&format!("folder/file{candidate}.txt")),
                (-31..=120).contains(&candidate)
            );
        }
        assert!(range.matches("file0.txt"));
        assert!(range.matches("file+12.txt"));
        assert!(!range.matches("file060.txt"));
        assert!(!range.matches("file-001.txt"));
        let wide = Glob::compile("{-9223372036854775808..9223372036854775807}").unwrap();
        assert!(wide.matches("-9223372036854775808"));
        assert!(wide.matches("9223372036854775807"));
        assert!(!wide.matches("9223372036854775808"));
        assert!(matches!(Glob::compile("{8..2}"), Err(Error::Invalid)));
        assert!(matches!(
            Glob::compile("{1..9223372036854775808}"),
            Err(Error::Limit)
        ));
    }
}
