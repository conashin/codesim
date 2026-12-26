//! Finds the preprocessor directives of a C / C++ file the way the compiler does: trigraphs, line
//! splices, comments and (raw) string literals are honoured, so nothing inside them counts.
//! Works on bytes because submissions need not be UTF-8. No file is followed or opened.

/// A directive and the bytes it occupies.
#[derive(Debug, Default)]
pub struct Directive {
    /// `if`, `include`, `line`, ...; a number for `# 12 "file"`; empty for a lone `#`
    pub name: String,
    /// the rest of the logical line, comments reduced to a space
    pub arg: String,
    /// offset of the introducing `#`
    pub start: usize,
    /// offset of the newline ending the logical line, or the length of the source
    pub end: usize,
    /// ordinary code appears between the previous directive and this one
    pub code_before: bool,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub directives: Vec<Directive>,
    /// a raw string has a line that looks like a preprocessor line marker
    pub marker_in_literal: bool,
    /// ordinary code appears after the last directive
    pub trailing_code: bool,
}

/// Drop a BOM and turn every line ending into `\n`, as the compiler does before anything else.
pub fn normalize(src: &[u8]) -> Vec<u8> {
    let src = src.strip_prefix(b"\xef\xbb\xbf").unwrap_or(src);
    let mut out = Vec::with_capacity(src.len());
    for (i, &c) in src.iter().enumerate() {
        match c {
            b'\r' if src.get(i + 1) == Some(&b'\n') => {}
            b'\r' => out.push(b'\n'),
            _ => out.push(c),
        }
    }
    out
}

/// The character at `i` after trigraphs and line splices, and the offset following it.
fn peek(s: &[u8], mut i: usize) -> Option<(u8, usize)> {
    loop {
        let (c, next) = match s.get(i..)? {
            [b'?', b'?', b'=', ..] => (b'#', i + 3),
            [b'?', b'?', b'/', ..] => (b'\\', i + 3),
            [c, ..] => (*c, i + 1),
            [] => return None,
        };
        if c == b'\\' {
            let mut j = next;
            while matches!(s.get(j), Some(b' ' | b'\t' | 0x0b | 0x0c)) {
                j += 1;
            }
            if s.get(j) == Some(&b'\n') {
                i = j + 1;
                continue;
            }
        }
        return Some((c, next));
    }
}

fn next_is(s: &[u8], i: usize, want: u8) -> Option<usize> {
    peek(s, i).filter(|p| p.0 == want).map(|p| p.1)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

/// Offset after a comment starting at `i` (whose first character ends at `n`), if there is one.
/// A `//` comment stops before its newline.
fn comment_end(s: &[u8], n: usize) -> Option<usize> {
    if let Some(mut j) = next_is(s, n, b'/') {
        while let Some((c, k)) = peek(s, j) {
            if c == b'\n' {
                break;
            }
            j = k;
        }
        return Some(j);
    }
    let mut j = next_is(s, n, b'*')?;
    while let Some((c, k)) = peek(s, j) {
        if c == b'*' {
            if let Some(end) = next_is(s, k, b'/') {
                return Some(end);
            }
        }
        j = k;
    }
    Some(s.len())
}

/// A raw string whose opening quote ends at `i`: offset after it, and whether it holds a marker.
/// Splices and trigraphs are not processed inside raw strings.
fn raw_string(s: &[u8], i: usize) -> (usize, bool) {
    let Some(open) = s[i..].iter().take(17).position(|&c| c == b'(') else { return (i, false) };
    let mut close = vec![b')'];
    close.extend_from_slice(&s[i..i + open]);
    close.push(b'"');
    let body = i + open + 1;
    let len = s[body..].windows(close.len()).position(|w| w == close);
    let end = len.map_or(s.len(), |l| body + l + close.len());
    let marker = s[body..end]
        .split(|&c| c == b'\n')
        .skip(1)
        .any(|l| l.starts_with(b"# ") && l.get(2).is_some_and(u8::is_ascii_digit));
    (end, marker)
}

pub fn scan(s: &[u8], c_lang: bool) -> Scan {
    let mut out = Scan::default();
    let mut current: Option<Directive> = None;
    let mut want_name = false;
    let mut line_start = true;
    let mut i = 0;
    while let Some((c, n)) = peek(s, i) {
        let begin = i;
        i = n;
        let space = if c == b'/' { comment_end(s, n) } else { None };
        if let Some(end) = space {
            i = end;
        }
        if c == b'\n' {
            if let Some(mut d) = current.take() {
                d.end = n - 1;
                out.directives.push(d);
            }
            line_start = true;
            continue;
        }
        if space.is_some() || matches!(c, b' ' | b'\t' | 0x0b | 0x0c) {
            if let Some(d) = current.as_mut().filter(|_| !want_name) {
                d.arg.push(' ');
            }
            continue;
        }
        // a token
        let mut word = vec![c];
        if c == b'"' || c == b'\'' {
            while let Some((x, k)) = peek(s, i).filter(|p| p.0 != b'\n') {
                i = k;
                word.push(x);
                if x == c {
                    break;
                }
                if x == b'\\' {
                    if let Some((y, k)) = peek(s, i).filter(|p| p.0 != b'\n') {
                        i = k;
                        word.push(y);
                    }
                }
            }
        } else if is_word(c) || (c == b'.' && peek(s, n).is_some_and(|p| p.0.is_ascii_digit())) {
            let number = c.is_ascii_digit() || c == b'.';
            while let Some((x, k)) = peek(s, i) {
                let exponent = number && matches!(x, b'+' | b'-') && matches!(word.last(), Some(b'e' | b'E'));
                if !(is_word(x) || (number && x == b'.') || exponent) {
                    break;
                }
                i = k;
                word.push(x);
            }
            let raw_prefix = matches!(word.as_slice(), b"R" | b"u8R" | b"uR" | b"UR" | b"LR");
            if !c_lang && raw_prefix {
                if let Some(quote) = next_is(s, i, b'"') {
                    let (end, marker) = raw_string(s, quote);
                    out.marker_in_literal |= marker;
                    i = end;
                    word.push(b'"');
                }
            }
        } else if c == b'#' || (c == b'%' && next_is(s, n, b':').is_some()) {
            // `#` or its digraph `%:`; a doubled one is the paste operator
            let after = if c == b'%' { next_is(s, n, b':').unwrap_or(n) } else { n };
            let doubled = next_is(s, after, b'#').or_else(|| next_is(s, after, b'%').and_then(|k| next_is(s, k, b':')));
            i = doubled.unwrap_or(after);
            if line_start && current.is_none() && doubled.is_none() {
                let code_before = std::mem::take(&mut out.trailing_code);
                current = Some(Directive { start: begin, code_before, ..Default::default() });
                want_name = true;
                line_start = false;
                continue;
            }
            word = if doubled.is_some() { b"##".to_vec() } else { b"#".to_vec() };
        }
        line_start = false;
        if let Some(d) = current.as_mut() {
            let text = String::from_utf8_lossy(&word);
            if want_name {
                want_name = false;
                if is_word(word[0]) {
                    d.name = text.into_owned();
                    continue;
                }
            }
            d.arg.push_str(&text);
        } else {
            out.trailing_code = true;
        }
    }
    if let Some(mut d) = current.take() {
        d.end = s.len();
        out.directives.push(d);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(src: &str) -> Vec<String> {
        scan(src.as_bytes(), false).directives.into_iter().map(|d| d.name).collect()
    }

    #[test]
    fn every_spelling_of_a_directive_is_found() {
        let src =
            "  #if A\n/* c */ # /* d */ ifdef B\n%:endif\n??=endif\n#\\\nifndef C\n#en\\\ndif\n# /* m\n */ line 7\n";
        assert_eq!(names(src), ["if", "ifdef", "endif", "endif", "ifndef", "endif", "line"]);
    }

    #[test]
    fn comments_and_literals_hide_directives() {
        let src = "// #if 0\n/*\n#line 1\n*/\nchar *s = \"#if\";\n// x \\\n#line 2\nauto r = R\"(\n#line 3\n)\";\n\
int a = x # y;\n#define S(a) \\\n  #a\n";
        assert_eq!(names(src), ["define"]);
        // C has no raw strings, so the quote ends at the newline and the next line is a directive
        assert_eq!(scan(b"char *r = R\"(\n#line 3\n)\";\n", true).directives.len(), 1);
    }

    #[test]
    fn extent_and_argument() {
        let src = b"int a;\n#include <cstdio> // io\n#if X /* one\ntwo */ && Y\nint b;\n# 12 \"f\"\n";
        let d = scan(src, false).directives;
        assert_eq!((d[0].name.as_str(), d[0].arg.trim()), ("include", "<cstdio>"));
        assert_eq!(&src[d[1].start..d[1].end], b"#if X /* one\ntwo */ && Y");
        assert_eq!(d[2].name, "12");
        assert_eq!([d[0].code_before, d[1].code_before, d[2].code_before], [true, false, true]);
        assert!(!scan(src, false).trailing_code);
    }

    #[test]
    fn marker_in_raw_string_and_line_endings() {
        assert!(scan(b"auto s = R\"(a\n# 1 \"x\" 1\n)\";", false).marker_in_literal);
        assert!(!scan(b"auto s = R\"(# 1 \"x\")\";", false).marker_in_literal);
        assert_eq!(normalize(b"\xef\xbb\xbfa\r\nb\rc"), b"a\nb\nc");
    }
}
