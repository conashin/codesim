//! Finds the preprocessor directives of a C / C++ file the way the compiler does: trigraphs, line
//! splices, comments and (raw) string literals are honoured, so nothing inside them counts.
//! Works on bytes because submissions need not be UTF-8. No file is followed or opened.
use std::collections::HashMap;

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
    /// `(<...>` on an `#if` line would be read differently if the compiler skipped the line
    pub ambiguous_header: bool,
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

/// What `??` followed by `c` stands for.
fn trigraph(c: u8) -> u8 {
    match c {
        b'=' => b'#',
        b'/' => b'\\',
        b'\'' => b'^',
        b'(' => b'[',
        b')' => b']',
        b'!' => b'|',
        b'<' => b'{',
        b'>' => b'}',
        _ => b'~',
    }
}

/// White space within a line; the compiler also takes a NUL for it.
fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | 0x0b | 0x0c | 0)
}

/// The character at `i` after trigraphs and line splices, and the offset following it.
fn peek(s: &[u8], mut i: usize) -> Option<(u8, usize)> {
    loop {
        let (c, next) = match s.get(i..)? {
            [b'?', b'?', x @ (b'=' | b'/' | b'\'' | b'(' | b')' | b'!' | b'<' | b'>' | b'-'), ..] => {
                (trigraph(*x), i + 3)
            }
            [c, ..] => (*c, i + 1),
            [] => return None,
        };
        if c == b'\\' {
            let mut j = next;
            while s.get(j).is_some_and(|&c| is_blank(c)) {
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
    let mut before = [String::new(), String::new()];
    // no `>` is left on this line
    let mut unclosed = false;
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
            before = Default::default();
            unclosed = false;
            continue;
        }
        if space.is_some() || is_blank(c) {
            if let Some(d) = current.as_mut().filter(|_| !want_name) {
                d.arg.push(' ');
            }
            continue;
        }
        // a token
        let mut word = vec![c];
        let takes_header = c == b'<'
            && !want_name
            && !unclosed
            && current.as_ref().is_some_and(|d| header_name_follows(&d.name, &before));
        // g++ reads a header name only on a line it evaluates, and `__has_include` can go by another name
        let conditional = current.as_ref().is_some_and(|d| matches!(d.name.as_str(), "if" | "elif"));
        if c == b'<' && conditional && before[1] == "(" && !unclosed {
            if let Some(end) = header_name(s, n) {
                let mut inside = Vec::new();
                let mut j = n;
                while let Some((x, k)) = peek(s, j).filter(|_| j < end) {
                    j = k;
                    inside.push(x);
                }
                out.ambiguous_header |= inside.iter().any(|x| matches!(x, b'"' | b'\'' | b'\\'))
                    || inside.windows(2).any(|w| w == b"/*" || w == b"//");
            }
        }
        if takes_header {
            match header_name(s, n) {
                Some(end) => {
                    while let Some((x, k)) = peek(s, i).filter(|_| i < end) {
                        i = k;
                        word.push(x);
                    }
                }
                None => unclosed = true,
            }
        } else if c == b'"' || c == b'\'' {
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
            before = [std::mem::take(&mut before[1]), text.into_owned()];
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

/// Offset after the line splices at `i`, which belong to no character.
fn after_splices(s: &[u8], mut i: usize) -> usize {
    loop {
        let mut j = match s.get(i..) {
            Some([b'\\', ..]) => i + 1,
            Some([b'?', b'?', b'/', ..]) => i + 3,
            _ => return i,
        };
        while s.get(j).is_some_and(|&c| is_blank(c)) {
            j += 1;
        }
        if s.get(j) != Some(&b'\n') {
            return i;
        }
        i = j + 1;
    }
}

fn newlines(s: &[u8]) -> usize {
    s.iter().filter(|&&c| c == b'\n').count()
}

/// System macros that paste their argument onto something, so that it names a macro not spelled out.
pub const PASTERS: [&str; 30] = [
    "__CONCAT",
    "INT8_C",
    "INT16_C",
    "INT32_C",
    "INT64_C",
    "INTMAX_C",
    "UINT8_C",
    "UINT16_C",
    "UINT32_C",
    "UINT64_C",
    "UINTMAX_C",
    "__INT64_C",
    "__INTMAX_C",
    "__UINT32_C",
    "__UINT64_C",
    "__UINTMAX_C",
    "__MATH_TG",
    "__MATH_TG_F32",
    "__MATH_TG_F64X",
    "__GLIBC_USE",
    "__f32",
    "__f32x",
    "__f64",
    "__f64x",
    "__f128",
    "__gthrw",
    "_GLIBCXX_HAS_NESTED_TYPE",
    "ElfW",
    "_ElfW",
    "_ElfW_1",
];

/// A universal character name, `\u00e9`, at `i`: the character and the offset after it.
fn ucn(s: &[u8], i: usize) -> Option<(char, usize)> {
    let (_, n) = peek(s, i).filter(|p| p.0 == b'\\')?;
    let (kind, mut j) = peek(s, n)?;
    let digits = match kind {
        b'u' => 4,
        b'U' => 8,
        _ => return None,
    };
    let mut value = 0;
    for _ in 0..digits {
        let (c, k) = peek(s, j)?;
        value = value * 16 + char::from(c).to_digit(16)?;
        j = k;
    }
    Some((char::from_u32(value)?, j))
}

/// An identifier in ASCII, the same however its other characters are written.
fn ascii_name(word: &[u8]) -> String {
    let word = String::from_utf8_lossy(word);
    word.chars().map(|c| if c.is_ascii() { c.to_string() } else { format!("_u{:x}_", u32::from(c)) }).collect()
}

/// A header name, in which nothing is a comment or a literal, is one only in a few places: right after
/// `#include` and inside `__has_include(`. `before` holds the last two tokens of the directive's
/// argument.
fn header_name_follows(directive: &str, before: &[String; 2]) -> bool {
    match directive {
        "include" | "include_next" | "import" => before[1].is_empty(),
        "if" | "elif" => before[1] == "(" && matches!(before[0].as_str(), "__has_include" | "__has_include_next"),
        _ => false,
    }
}

/// Offset after a header name `<...>` that starts at `i` and ends on the same line.
fn header_name(s: &[u8], mut i: usize) -> Option<usize> {
    while let Some((c, n)) = peek(s, i).filter(|p| p.0 != b'\n') {
        if c == b'>' {
            return Some(n);
        }
        i = n;
    }
    None
}

/// Text of one file, cut where it belongs to a macro (an index into the list of macros).
type Pieces = Vec<(Option<usize>, String)>;

fn push(pieces: &mut Pieces, owner: Option<usize>, text: &str) {
    match pieces.last_mut() {
        Some((last, s)) if *last == owner => s.push_str(text),
        _ => pieces.push((owner, text.to_string())),
    }
}

#[derive(Default)]
struct Macro {
    name: String,
    /// identifiers in its body
    words: Vec<String>,
    /// its body pastes tokens, so that it can name another macro without spelling it
    pastes: bool,
    /// the last token of the body read so far
    last: String,
}

#[derive(Clone, Copy, PartialEq)]
enum At {
    Code,
    DirectiveName,
    MacroName,
    /// right after the name, where `(` starts a parameter list
    AfterName,
    Parameters,
    Body,
    OtherDirective,
}

/// Cut one normalized file into `pieces`; `used` collects the identifiers of ordinary code.
fn read_code(s: &[u8], c_lang: bool, macros: &mut Vec<Macro>, used: &mut Vec<String>) -> Pieces {
    let mut pieces = Pieces::new();
    let (mut at, mut line_start, mut i) = (At::Code, true, 0);
    // the directive being read and the last two tokens of its argument: a header name, in which nothing
    // is a comment, is one only in a few places
    let mut directive = String::new();
    let mut before = [String::new(), String::new()];
    // no `>` is left on this line
    let mut unclosed = false;
    loop {
        let start = after_splices(s, i);
        push(&mut pieces, None, &"\n".repeat(newlines(&s[i..start])));
        let Some((c, n)) = peek(s, start) else { break };
        let owner = (at == At::Body).then(|| macros.len() - 1);
        let comment = if c == b'/' { comment_end(s, n) } else { None };
        if c == b'\n' {
            push(&mut pieces, None, "\n");
            (at, line_start, i, unclosed) = (At::Code, true, n, false);
            directive.clear();
            before = Default::default();
            continue;
        }
        if comment.is_some() || is_blank(c) {
            if at == At::AfterName {
                at = At::Body;
            }
            i = comment.unwrap_or(n);
            push(&mut pieces, owner, " ");
            push(&mut pieces, None, &"\n".repeat(newlines(&s[start..i])));
            continue;
        }
        // a token
        if c == b'<' && at == At::OtherDirective && !unclosed && header_name_follows(&directive, &before) {
            match header_name(s, n) {
                Some(end) => {
                    i = end;
                    push(&mut pieces, None, &"\n".repeat(newlines(&s[start..i])));
                    continue;
                }
                None => unclosed = true,
            }
        }
        i = n;
        let mut word = vec![c];
        let text: String;
        if c == b'"' || c == b'\'' {
            // one that is not closed ends with its line, as for the compiler
            while let Some((x, k)) = peek(s, i).filter(|p| p.0 != b'\n') {
                i = k;
                if x == c {
                    break;
                }
                if x == b'\\' {
                    if let Some((_, k)) = peek(s, i).filter(|p| p.0 != b'\n') {
                        i = k;
                    }
                }
            }
            text = "\"S\"".into();
        } else if is_word(c)
            || (c == b'.' && peek(s, n).is_some_and(|p| p.0.is_ascii_digit()))
            || (c == b'\\' && ucn(s, start).is_some())
        {
            let number = c.is_ascii_digit() || c == b'.';
            if let Some((first, end)) = ucn(s, start) {
                word = first.to_string().into_bytes();
                i = end;
            }
            while let Some((x, k)) = peek(s, i) {
                if let Some((next, end)) = ucn(s, i) {
                    word.extend(next.to_string().bytes());
                    i = end;
                    continue;
                }
                let exponent = number && matches!(x, b'+' | b'-') && matches!(word.last(), Some(b'e' | b'E'));
                if !(is_word(x) || (number && x == b'.') || exponent) {
                    break;
                }
                i = k;
                word.push(x);
            }
            let raw_prefix = matches!(word.as_slice(), b"R" | b"u8R" | b"uR" | b"UR" | b"LR");
            match next_is(s, i, b'"').filter(|_| !c_lang && raw_prefix) {
                Some(quote) => {
                    i = raw_string(s, quote).0;
                    text = "\"S\"".into();
                }
                None => text = ascii_name(&word),
            }
        } else if c == b'#' || (c == b'%' && next_is(s, n, b':').is_some()) {
            let after = if c == b'%' { next_is(s, n, b':').unwrap_or(n) } else { n };
            let doubled = next_is(s, after, b'#').or_else(|| next_is(s, after, b'%').and_then(|k| next_is(s, k, b':')));
            i = doubled.unwrap_or(after);
            if line_start && at == At::Code && doubled.is_none() {
                (at, line_start) = (At::DirectiveName, false);
                push(&mut pieces, None, &"\n".repeat(newlines(&s[start..i])));
                continue;
            }
            text = if doubled.is_some() { "##".into() } else { "#".into() };
        } else {
            text = String::from_utf8_lossy(&word).into_owned();
        }
        line_start = false;
        let name = text.as_bytes().first().is_some_and(|&c| is_word(c) && !c.is_ascii_digit());
        if at == At::AfterName {
            at = if text == "(" { At::Parameters } else { At::Body };
        }
        match at {
            At::Code => {
                push(&mut pieces, None, &text);
                if name {
                    used.push(text);
                }
            }
            At::DirectiveName => {
                at = if text == "define" { At::MacroName } else { At::OtherDirective };
                directive = text;
            }
            At::MacroName if name => {
                macros.push(Macro { name: text, ..Default::default() });
                at = At::AfterName;
            }
            At::MacroName => at = At::OtherDirective,
            At::Parameters if text == ")" => at = At::Body,
            At::Body => {
                let k = macros.len() - 1;
                push(&mut pieces, Some(k), &text);
                // after a comma `##` only drops it before empty variable arguments, and forms no name
                macros[k].pastes |= text == "##" && macros[k].last != ",";
                macros[k].last.clone_from(&text);
                if name {
                    macros[k].words.push(text);
                }
            }
            At::OtherDirective => before = [std::mem::take(&mut before[1]), text],
            At::Parameters | At::AfterName => {}
        }
        push(&mut pieces, None, &"\n".repeat(newlines(&s[start..i])));
    }
    pieces
}

/// The files of one program as the compiler reads them, for comparing what was written: splices and
/// trigraphs applied, comments blanked, literals replaced by `"S"`, and of the directives only the
/// bodies of macros, all of them or those that code uses. Every line stays on its line number.
pub fn code_text(files: &[Vec<u8>], c_lang: bool, every_macro: bool) -> Vec<String> {
    let (mut macros, mut used) = (Vec::new(), Vec::new());
    // one file at a time: a comment left open in one hides nothing of the next
    let read: Vec<Pieces> = files.iter().map(|f| read_code(f, c_lang, &mut macros, &mut used)).collect();

    let mut kept = vec![every_macro; macros.len()];
    let mut unspelled = false;
    let mut named: HashMap<&str, Vec<usize>> = HashMap::new();
    for (k, m) in macros.iter().enumerate() {
        named.entry(m.name.as_str()).or_default().push(k);
    }
    let mut wanted: Vec<&str> = used.iter().map(String::as_str).collect();
    while let Some(word) = wanted.pop() {
        unspelled |= PASTERS.contains(&word);
        for k in named.remove(word).unwrap_or_default() {
            kept[k] = true;
            unspelled |= macros[k].pastes;
            wanted.extend(macros[k].words.iter().map(String::as_str));
        }
    }
    // a name that is put together may be any of them
    if unspelled {
        kept.fill(true);
    }
    read.into_iter()
        .map(|pieces| pieces.into_iter().filter(|(k, _)| k.is_none_or(|k| kept[k])).map(|p| p.1).collect())
        .collect()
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

    fn words(src: &str, c_lang: bool) -> String {
        let text = code_text(&[src.as_bytes().to_vec()], c_lang, false).remove(0);
        assert_eq!(text.matches('\n').count(), src.matches('\n').count(), "{text:?}");
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn code_text_keeps_what_the_compiler_reads() {
        // macro bodies however the directive is spelled, as long as the macro is used
        for define in [
            "#define F(x) g(x)",
            "/* c\n*/#define/**/F(x) g(x)",
            "#\x0cdefine F(x) g(x)",
            "#\0define F(x) g(x)",
            "%:define F(x) g(x)",
            "??=def??/\nine F(x) g(x)",
            "#define F(x) \\ \n  g(x)",
        ] {
            assert_eq!(words(&format!("{define}\nint a = F(1);\n"), false), "g(x) int a = F(1);", "{define:?}");
        }
        assert_eq!(words("#include <x>\n#define UNUSED y\n#if A\nint a;\n#endif\n", false), "int a;");
        assert_eq!(words("#define A B\n#define B b\n#define C c\nA\n", false), "B b A");
        // a pasted name is not spelled, so every body is kept
        assert_eq!(words("#define G(a) a##a\n#define XX x\nG(X)\n", false), "a##a x G(X)");
        assert_eq!(words("#define AB x\n__CONCAT(A, B)\n", false), "x __CONCAT(A, B)");
        assert_eq!(words("#define AB x\nINT64_C(A)\n", false), "x INT64_C(A)");
        // pasting that nothing reaches, or that cannot form a name, puts nothing together
        let unused = "#define CAT(a, b) a##b\n#define D(f, ...) g(f, ##__VA_ARGS__)\n#define U y\n";
        assert_eq!(words(&format!("{unused}D(1);\n"), false), "g(f, ##__VA_ARGS__) D(1);");
        // the same name however its characters are written
        for (define, use_) in [("\\u00e9", "é"), ("é", "\\U000000e9"), ("a\\u00e9b", "aéb")] {
            assert_eq!(
                words(&format!("#define {define} x\n{use_};\n"), false).split(' ').next(),
                Some("x"),
                "{define}"
            );
        }
    }

    #[test]
    fn code_text_is_not_fooled_by_what_looks_like_a_comment() {
        for hidden in [
            "auto q = R\"(\" /* )\"; keep; // */\n",
            "auto q = \"a\\\n/*\"; keep; // */\n",
            "auto q = \"a\\ \n/*\"; keep; // */\n",
            "auto q = \"??/\" /* \"; keep; // */\n",
            "/* x *??/\n/ keep; /* */\n",
            "x = y ??' '\"'; keep; '\"';\n",
            "// x\rkeep;\n",
            "#define $R\nauto q = $R\"(\"; keep; //)\"\n",
            "#if 0\ndon't /*\n#endif\nkeep; // */\n",
            "#if 0\n#include <R\"(>\n#endif\nkeep;\n",
            "#if __has_include(<R\"(>)\n#endif\nkeep;\n",
            "#if 0\n#include </*>\n#endif\nkeep; // */\n",
            "#if __has_include(</*>)\n#endif\nkeep; // */\n",
            "#if 1 < 2 //> /*\n#endif\nkeep; // */\n",
            "#if 0\n#elif 1 < 2 //> /*\n#endif\nkeep; // */\n",
            "#pragma region a<b //> /*\nkeep; // */\n",
            "#if 1 < 2 /* > R\"( */\n#endif\nkeep; // )\"\n",
        ] {
            let text = code_text(&[normalize(hidden.as_bytes())], false, false).remove(0);
            assert!(text.contains("keep"), "{hidden:?} -> {text:?}");
        }
        // C has no raw strings, and one file's open comment ends with that file
        assert!(words("#define R\nchar *q = R\"(\";\nkeep;\n", true).contains("keep"));
        let two = code_text(&[b"/* open".to_vec(), b"keep;".to_vec()], false, false);
        assert_eq!(two[1], "keep;");
        assert_eq!(words("a = \"x\" 'y' u8R\"(z\n)\"; // c\n", false), "a = \"S\" \"S\" \"S\" ;");
        // a `<` without its `>` opens no header name, and one split by a splice keeps the lines
        assert_eq!(words("#if A < B /*\n*/\nk;\n", false), "k;");
        assert_eq!(words("%\\\n:define Z 1\nk;\n", false), "k;");
    }

    #[test]
    fn marker_in_raw_string_and_line_endings() {
        assert!(scan(b"auto s = R\"(a\n# 1 \"x\" 1\n)\";", false).marker_in_literal);
        assert!(!scan(b"auto s = R\"(# 1 \"x\")\";", false).marker_in_literal);
        assert_eq!(normalize(b"\xef\xbb\xbfa\r\nb\rc"), b"a\nb\nc");
    }
}
