//! libclang has its own preprocessor, so `#ifndef __clang__` and the like could hide code from the
//! AST rules. The AST is therefore built from copies that g++ has already preprocessed:
//!
//! 1. every conditional branch gets a marker `#pragma`, and g++ -E says which ones are live;
//! 2. with dead branches and conditionals blanked and the system `#include`s set aside, g++ -E
//!    expands the submission's own macros. System macros stay for libclang to expand, and of the
//!    submission's definitions only those of keywords and literals reach it.
//!
//! The copies are then preprocessed in full and compared with the preprocessed submission: a difference
//! means that libclang would not see the program that is compiled.
//!
//! g++ only ever runs through the sandbox tool runner, and only the lines that belong to the
//! submission's own files are taken from its output.
use crate::directives::{normalize, scan, Directive};
use crate::lang::Lang;
use crate::sandbox::{read_untrusted, Build, CopiedFile, Sandbox};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

const WALL_SEC: f64 = 60.0;
const MAX_OUTPUT: u64 = 64 << 20;

pub struct Prepared {
    /// `build` with `files` pointing at the preprocessed copies, or unchanged on failure
    pub build: Build,
    /// why the AST may not cover everything that g++ compiles
    pub unverified: Option<String>,
}

enum Failure {
    /// the submission does something that cannot be represented faithfully
    Unfaithful(&'static str),
    /// preprocessing did not run through; expected when the submission does not build
    Broken(String),
}

impl<E: std::error::Error> From<E> for Failure {
    fn from(e: E) -> Failure {
        Failure::Broken(e.to_string())
    }
}

pub fn prepare(sb: &Sandbox, lang: Lang, build: &Build) -> Prepared {
    let (build, why) = match rewrite(sb, lang, build) {
        Ok((copies, why)) => (copies, why.map(str::to_string)),
        Err(Failure::Unfaithful(why)) => (build.clone(), Some(why.to_string())),
        Err(Failure::Broken(why)) => (build.clone(), build.ok.then_some(why)),
    };
    Prepared { build, unverified: why.map(|w| format!("無法確認 AST 涵蓋全部程式碼：{w}")) }
}

/// The tokens of preprocessed text, each marked when it is on a `#` line, which ends with a "\n". What a
/// literal holds is left out (`""` and `0` stand for it): own macros are expanded in the copies, so `#x`
/// or `__LINE__` inside a system macro may give another value there without any code being different.
fn tokens(lang: Lang, text: &str) -> impl Iterator<Item = (&str, bool)> {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let token = TOKEN.get_or_init(|| {
        // one alternative per kind of token, so that nothing is looked for inside another
        Regex::new(concat!(
            r#"\n|[ \t\r\x0b\x0c]+|(?:u8|[uUL])?R"[^()\\\s"]{0,16}\(|"#,
            r#"(?:u8|[uUL])?(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|"#,
            // a quote that nothing closes takes the rest of its line with it
            r#"["'][^\n]*|\.?[0-9](?:[eE][+-]|[\w.])*|"#,
            r#"(?:\$|[^\W\d]|[^\x00-\x7f\s\x{FFFD}])(?:[\w$]|[^\x00-\x7f\s\x{FFFD}])*|\S"#
        ))
        .unwrap()
    });
    let (mut at, mut line_start, mut directive) = (0, true, false);
    // the end of the last literal: what is glued to it is its suffix and starts no raw string
    let mut literal_end = usize::MAX;
    std::iter::from_fn(move || loop {
        let found = token.find_at(text, at)?;
        let mut t = found.as_str();
        at = found.end();
        if t == "\n" {
            line_start = true;
            if std::mem::take(&mut directive) {
                return Some((t, true));
            }
            continue;
        }
        if t.starts_with([' ', '\t', '\r', '\x0b', '\x0c']) {
            continue;
        }
        directive |= line_start && t == "#";
        line_start = false;
        if t.starts_with(['"', '\'']) && !(t.len() > 1 && t.ends_with(&t[..1])) {
            // a stray quote: kept as written
        } else if let Some((prefix, delim)) = t.strip_suffix('(').and_then(|t| t.split_once("R\"")) {
            if lang == Lang::C || literal_end == found.start() {
                // no raw string: the prefix is a word, and what follows is read on its own
                at = found.start() + prefix.len() + 1;
            } else {
                let close = format!("){delim}\"");
                at = text[at..].find(&close).map_or(text.len(), |i| at + i + close.len());
                literal_end = at;
            }
            // kept as written, so that nothing read into it by mistake is lost to the comparison
            t = &text[found.start()..at];
        } else if t.ends_with(['"', '\'']) {
            literal_end = at;
            t = "\"\"";
        } else if t.trim_start_matches('.').starts_with(|c: char| c.is_ascii_digit()) {
            t = "0";
        }
        return Some((t, directive));
    })
}

/// Keywords and predefined macros of clang that g++ takes for ordinary names.
const CLANG_ONLY: [&str; 14] = [
    "__cdecl",
    "__stdcall",
    "__fastcall",
    "__thiscall",
    "__vectorcall",
    "__regcall",
    "__pascal",
    "__private_extern__",
    "_Nonnull",
    "_Nullable",
    "_Nullable_result",
    "_Null_unspecified",
    "__seg_gs",
    "__seg_fs",
];

/// C11 keywords that g++ takes for ordinary names in C++.
const C_ONLY: [&str; 7] =
    ["_Alignas", "_Alignof", "_Atomic", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local"];

/// The names of the form `__x__` that are words of GNU C or C++, not macros.
const GNU_WORDS: [&str; 17] = [
    "__FUNCTION__",
    "__PRETTY_FUNCTION__",
    "__alignof__",
    "__asm__",
    "__attribute__",
    "__complex__",
    "__const__",
    "__extension__",
    "__imag__",
    "__inline__",
    "__label__",
    "__real__",
    "__restrict__",
    "__signed__",
    "__typeof__",
    "__volatile__",
    "__func__",
];

/// Whether clang may know a name that g++ takes for an ordinary one. g++ has expanded every macro it
/// knows, so a `__x__` that is left and is none of its words can only be the submission's own name, or one
/// that clang predefines, such as `__INT32_C_SUFFIX__` or `__clang__`.
fn clang_may_know(name: &str) -> bool {
    CLANG_ONLY.contains(&name)
        || (name.len() > 4 && name.starts_with("__") && name.ends_with("__") && !GNU_WORDS.contains(&name))
}

/// Why libclang, or the comparison with g++, may take the submission's lines of pass-2 output for other
/// code than g++ does.
fn read_otherwise(lang: Lang, text: &str) -> Option<&'static str> {
    let mut directive: Vec<&str> = Vec::new();
    for (t, in_directive) in tokens(lang, text) {
        if !in_directive {
            if clang_may_know(t) || (lang == Lang::Cpp && C_ONLY.contains(&t)) {
                return Some("使用 clang 另有意義的名稱");
            }
        } else if t != "\n" {
            directive.push(t);
        } else {
            let why = directive_read_otherwise(lang, &directive);
            if why.is_some() {
                return why;
            }
            directive.clear();
        }
    }
    directive_read_otherwise(lang, &directive)
}

/// The tokens of one `#` line.
fn directive_read_otherwise(lang: Lang, line: &[&str]) -> Option<&'static str> {
    // a complete literal on its line is read the same by everyone; anything else may not be
    let half_raw =
        |t: &&str| t.contains("R\"") && (t.contains('\n') || t.starts_with(['"', '\'']) || !t.ends_with('"'));
    if line.iter().any(half_raw) {
        return Some("指示詞中含不完整的 raw string");
    }
    match *line {
        ["#", "pragma", "clang", "module" | "__debug", ..] => Some("含 clang 專用的 pragma"),
        // they change which macros gcc has, but not under -E
        ["#", "pragma", "GCC", "target" | "optimize", ..] if lang == Lang::C => Some("含改變編譯器巨集的 pragma"),
        _ => None,
    }
}

const KEYWORDS: &str = "alignas alignof asm auto bool break case catch char char16_t char32_t class const \
constexpr const_cast continue decltype default delete do double dynamic_cast else enum explicit export \
extern false float for friend goto if inline int long mutable namespace new noexcept nullptr operator \
private protected public register reinterpret_cast restrict return short signed sizeof static \
static_assert static_cast struct switch template this thread_local throw true try typedef typeid typename \
union unsigned using virtual void volatile wchar_t while _Bool __alignof__ __const__ __inline __inline__ \
__int128 __restrict __restrict__ __signed__ __typeof__ __volatile__";

/// The lines, counted from 0, that begin inside a raw string.
fn lines_in_raw_strings(lang: Lang, text: &str) -> HashSet<usize> {
    let mut inside = HashSet::new();
    let (mut line, mut done) = (0, 0);
    for (t, _) in tokens(lang, text).filter(|(t, _)| *t != "\n" && t.contains('\n')) {
        // only a raw string spans lines, and it is yielded as the slice of `text` that it is
        let at = t.as_ptr() as usize - text.as_ptr() as usize;
        line += text[done..at].matches('\n').count();
        done = at;
        inside.extend((1..=t.matches('\n').count()).map(|k| line + k));
    }
    inside
}

/// A `#define` line of pass-2 output as the copy for libclang gets it. The system headers may test what
/// the submission defines, so a macro that stands for keywords and literals stays. Any other is taken
/// away, as are the names of the compiler's own words such as `__attribute__`, which system macros are
/// built from: g++ has expanded it wherever it is used, and libclang must not expand it anywhere else, such as
/// in a system macro or header. Should that change what the copy means, the comparison with g++ sees it.
fn definition(lang: Lang, line: &[u8]) -> Option<Vec<u8>> {
    static DEFINE: OnceLock<Regex> = OnceLock::new();
    let define = DEFINE.get_or_init(|| Regex::new(r"^#define ([^\s(]+)(\(?)(.*)$").unwrap());
    let text = String::from_utf8_lossy(line);
    let found = define.captures(&text)?;
    // names from other compilers that students define; the rest of the `__x` names are the headers' own
    let habit = ["__forceinline", "__inline", "__int8", "__int16", "__int32", "__int64"].contains(&&found[1]);
    let internal =
        !habit && found[1].strip_prefix("__").is_some_and(|n| n.starts_with(|c: char| c.is_ascii_lowercase()));
    let words = !internal
        && found[2].is_empty()
        && tokens(lang, &found[3]).all(|(t, _)| {
            matches!(t, "\"\"" | "0" | "(" | ")" | "-" | "+") || KEYWORDS.split_whitespace().any(|k| k == t)
        });
    Some(if words { line.to_vec() } else { format!("#undef {}", &found[1]).into_bytes() })
}

/// `#pragma x` as the operator that stands for it, which can share its line with other code.
fn pragma_operator(line: &[u8]) -> Vec<u8> {
    let body = line.trim_ascii().strip_prefix(b"#pragma ").unwrap_or(line);
    let mut out = b"_Pragma(\"".to_vec();
    for &c in body {
        if c == b'"' || c == b'\\' {
            out.push(b'\\');
        }
        out.push(c);
    }
    out.extend_from_slice(b"\")");
    out
}

struct Source {
    rel: PathBuf,
    text: Vec<u8>,
    directives: Vec<Directive>,
    trailing_code: bool,
    is_source: bool,
}

/// Pass-2 input and the directive lines that libclang must see again (line number, text).
struct Resolved {
    text: Vec<u8>,
    kept: Vec<(usize, String)>,
}

impl Source {
    fn conditional(d: &Directive) -> bool {
        matches!(d.name.as_str(), "if" | "ifdef" | "ifndef" | "elif" | "elifdef" | "elifndef" | "else" | "endif")
    }

    fn opens(d: &Directive) -> bool {
        matches!(d.name.as_str(), "if" | "ifdef" | "ifndef")
    }

    fn branches(&self) -> usize {
        self.directives.iter().filter(|d| Self::conditional(d) && d.name != "endif").count()
    }

    /// The text with a marker after every directive that opens a branch. `#line` keeps the
    /// numbering (and so `__LINE__`) of the original.
    fn instrumented(&self, tag: &str, first_id: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut done, mut line, mut id) = (0, 1, first_id);
        for d in self.directives.iter().filter(|d| Self::conditional(d)) {
            line += newlines(&self.text[done..d.end]);
            out.extend_from_slice(&self.text[done..d.end]);
            done = d.end;
            if d.name != "endif" {
                out.extend(format!("\n#pragma codesim_live_{tag} {id}").bytes());
                id += 1;
            }
            out.extend(format!("\n#line {}", line + 1).bytes());
        }
        out.extend_from_slice(&self.text[done..]);
        out
    }

    /// Indexes of the `#ifndef` and the `#endif` of an include guard that closes the header. Includes,
    /// pragmas and declarations may come before it.
    fn guard(&self) -> Option<(usize, usize)> {
        let start = self.directives.iter().position(|d| !matches!(d.name.as_str(), "include" | "pragma"))?;
        let [first, define, ..] = &self.directives[start..] else { return None };
        let arg: String = first.arg.split_whitespace().collect();
        let name = match first.name.as_str() {
            "ifndef" => arg.as_str(),
            "if" => arg.strip_prefix("!defined").map(|a| a.trim_start_matches('(').trim_end_matches(')'))?,
            _ => return None,
        };
        if self.is_source || self.trailing_code || name.is_empty() {
            return None;
        }
        if define.name != "define" || define.arg.split_whitespace().next() != Some(name) {
            return None;
        }
        let mut depth = 0;
        for (i, d) in self.directives.iter().enumerate().skip(start) {
            if Self::opens(d) {
                depth += 1;
            } else if d.name == "endif" {
                depth -= 1;
                if depth == 0 {
                    return (i + 1 == self.directives.len()).then_some((start, i));
                }
            } else if depth == 1 && Self::conditional(d) {
                return None;
            }
        }
        None
    }

    /// Blank the conditional directives and the branches g++ did not take, and set the system
    /// `#include`s aside. A live include guard stays, under a name no compiler predefines.
    fn resolve(
        &self,
        live: &HashSet<usize>,
        first_id: usize,
        own: &HashMap<PathBuf, usize>,
        once: &str,
        held: &mut Vec<String>,
        tag: &str,
    ) -> Result<Resolved, Failure> {
        let guard = self.guard().filter(|_| live.contains(&first_id));
        let mut out = self.text.clone();
        let mut id = first_id;
        // per open group: how many branches were live, and where the current dead one began
        let mut groups: Vec<(usize, Option<usize>)> = Vec::new();
        // open groups that are in a dead branch: what is inside one is blanked along with it, not
        // again at every level of nesting
        let mut dead = 0usize;
        for (i, d) in self.directives.iter().enumerate().filter(|(_, d)| Self::conditional(d)) {
            if guard.is_some_and(|(start, end)| i == start || i == end) {
                id += usize::from(guard.is_some_and(|g| i == g.0));
                continue;
            }
            if Self::opens(d) {
                groups.push((0, None));
            } else {
                let group = groups.last_mut().ok_or(Failure::Unfaithful("條件編譯指示詞不成對"))?;
                if let Some(from) = group.1.take() {
                    dead -= 1;
                    if dead == 0 {
                        blank(&mut out, from, d.start);
                    }
                }
            }
            if dead == 0 {
                blank(&mut out, d.start, d.end);
            }
            if d.name == "endif" {
                if groups.pop().is_some_and(|g| g.0 > 1) {
                    return Err(Failure::Unfaithful("同一條件編譯區塊有多個分支生效（標頭被重複引入）"));
                }
                continue;
            }
            if let Some(group) = groups.last_mut() {
                if live.contains(&id) {
                    group.0 += 1;
                } else {
                    group.1 = Some(d.end);
                    dead += 1;
                }
            }
            id += 1;
        }

        let mut text = Vec::new();
        let mut kept = Vec::new();
        let (mut done, mut line, mut counted) = (0, 1, 0);
        for (i, d) in self.directives.iter().enumerate() {
            line += newlines(&self.text[counted..d.start]);
            counted = d.start;
            // a blanked `#` means the directive sits in a dead branch
            if out[d.start] == b' ' {
                continue;
            }
            let new = if guard.is_some_and(|g| i == g.0) {
                kept.push((line, format!("#ifndef {once}")));
                format!("#ifndef {once}")
            } else if guard.is_some_and(|g| i == g.0 + 1) {
                format!("#define {once}")
            } else if guard.is_some_and(|g| i == g.1) {
                kept.push((line, "#endif".into()));
                continue;
            } else if d.name == "pragma" && d.arg.trim() == "once" {
                kept.push((line, "#pragma once".into()));
                continue;
            } else if let Some(include) = self.system_include(d, own) {
                held.push(include);
                format!("#pragma codesim_inc_{tag} {}", held.len() - 1)
            } else {
                continue;
            };
            text.extend_from_slice(&out[done..d.start]);
            text.extend(new.bytes());
            text.extend(std::iter::repeat_n(b'\n', newlines(&out[d.start..d.end])));
            done = d.end;
        }
        text.extend_from_slice(&out[done..]);
        Ok(Resolved { text, kept })
    }

    /// The `#include` line, if it names a file outside the submission. A computed include
    /// (`#include NAME`) is left for g++.
    fn system_include(&self, d: &Directive, own: &HashMap<PathBuf, usize>) -> Option<String> {
        if !matches!(d.name.as_str(), "include" | "include_next" | "import") {
            return None;
        }
        let arg = d.arg.trim();
        if let Some(quoted) = arg.strip_prefix('"').and_then(|a| a.split('"').next()) {
            let dir = self.rel.parent().unwrap_or(Path::new(""));
            if own.contains_key(&clean(&dir.join(quoted))) {
                return None;
            }
        } else if !arg.starts_with('<') {
            return None;
        }
        Some(format!("#{} {arg}", d.name))
    }
}

fn newlines(s: &[u8]) -> usize {
    s.iter().filter(|&&c| c == b'\n').count()
}

fn blank(s: &mut [u8], from: usize, to: usize) {
    for c in s[from..to].iter_mut().filter(|c| **c != b'\n') {
        *c = b' ';
    }
}

/// Resolve `.` and `..` without touching the file system.
fn clean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir if out.file_name().is_some() => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// Undo the quoting of a file name in a line marker (`\\`, `\"` and octal for non-ASCII bytes).
fn unquote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 == s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        i += 1;
        let digits = s[i..].iter().take(3).take_while(|c| (b'0'..=b'7').contains(c)).count();
        if digits > 0 {
            out.push(s[i..i + digits].iter().fold(0u8, |v, c| v.wrapping_mul(8).wrapping_add(c - b'0')));
            i += digits;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

/// `# 12 "name" 1 3` -> (12, name, flags)
fn marker(line: &[u8]) -> Option<(usize, PathBuf, &[u8])> {
    use std::os::unix::ffi::OsStringExt;
    let rest = line.strip_prefix(b"# ")?;
    let space = rest.iter().position(|&c| c == b' ')?;
    let n = std::str::from_utf8(&rest[..space]).ok()?.parse().ok()?;
    let rest = rest[space + 1..].strip_prefix(b"\"")?;
    let quote = rest.iter().rposition(|&c| c == b'"')?;
    let name = std::ffi::OsString::from_vec(unquote(&rest[..quote]));
    Some((n, clean(Path::new(&name)), &rest[quote + 1..]))
}

type Lines = BTreeMap<usize, Vec<u8>>;

/// Add one inclusion of a file to what is known about it. Two inclusions that expand a line
/// differently cannot both be represented.
fn merge(into: &mut Option<Lines>, part: Lines) -> Result<(), Failure> {
    let lines = into.get_or_insert_with(Lines::new);
    for (n, text) in part {
        match lines.get(&n) {
            Some(old) if !old.trim_ascii().is_empty() => {
                if !text.trim_ascii().is_empty() && old.trim_ascii() != text.trim_ascii() {
                    return Err(Failure::Unfaithful("同一行在不同引入處的展開結果不同"));
                }
            }
            _ => {
                lines.insert(n, text);
            }
        }
    }
    Ok(())
}

/// Split preprocessor output into the lines of the submission's own files. `written` gets the same lines
/// as g++ wrote them.
fn collect(
    output: &[u8],
    own: &HashMap<PathBuf, usize>,
    files: &mut [Option<Lines>],
    written: &mut Vec<u8>,
) -> Result<(), Failure> {
    let mut stack: Vec<(Option<usize>, Lines)> = vec![(None, Lines::new())];
    let mut line = 1;
    for l in output.split(|&c| c == b'\n') {
        if let Some((n, name, flags)) = marker(l) {
            let file = own.get(&name).copied();
            let flags: Vec<&[u8]> = flags.split(|&c| c == b' ').collect();
            if flags.contains(&&b"1"[..]) {
                stack.push((file, Lines::new()));
            } else {
                if flags.contains(&&b"2"[..]) && stack.len() > 1 {
                    if let Some((Some(f), part)) = stack.pop() {
                        merge(&mut files[f], part)?;
                    }
                }
                if let Some(top) = stack.last_mut().filter(|t| t.0 != file) {
                    if let (Some(f), part) = std::mem::replace(top, (file, Lines::new())) {
                        merge(&mut files[f], part)?;
                    }
                }
            }
            line = n;
            continue;
        }
        if let Some((Some(_), lines)) = stack.last_mut() {
            written.extend_from_slice(l);
            written.push(b'\n');
            let slot = lines.entry(line).or_default();
            let pragma = |s: &[u8]| s.trim_ascii_start().starts_with(b"#pragma ");
            // g++ puts a `_Pragma` on a line of its own; in the copy it goes back among the code
            if pragma(slot) && !l.trim_ascii().is_empty() {
                *slot = pragma_operator(slot);
            }
            if slot.is_empty() {
                slot.extend_from_slice(l);
            } else {
                slot.push(b' ');
                slot.extend(if pragma(l) { pragma_operator(l) } else { l.to_vec() });
            }
        }
        line += 1;
    }
    for (file, part) in stack {
        if let Some(f) = file {
            merge(&mut files[f], part)?;
        }
    }
    Ok(())
}

fn write(dir: &Path, rel: &Path, text: &[u8]) -> Result<PathBuf, Failure> {
    let path = dir.join(rel);
    if let Some(parent) = path.parent().filter(|p| *p != dir) {
        fs::create_dir_all(parent)?;
        let mut p = parent;
        while p != dir {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755))?;
            p = p.parent().unwrap_or(dir);
        }
    }
    fs::write(&path, text)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    Ok(path)
}

/// `g++ -E` on one source file in `dir`.
fn preprocess(sb: &Sandbox, lang: Lang, dir: &Path, rel: &Path, extra: &[&str]) -> Result<Vec<u8>, Failure> {
    let (cc, std) = if lang == Lang::C { ("gcc", "-std=c11") } else { ("g++", "-std=c++11") };
    let source = format!("./{}", rel.to_string_lossy());
    // `dir` is read-only to the compiler; the result goes to a directory of its own
    let out_dir = sb.scratch_dir("pp_out").map_err(|e| Failure::Broken(e.to_string()))?.0;
    let out = out_dir.join("codesim.ii");
    let out_arg = out.to_string_lossy();
    let mut cmd = vec![cc, std, "-O2", "-E"];
    cmd.extend(extra);
    cmd.extend(["-o", &out_arg, &source]);
    let (rc, log) = sb.run_tool(&cmd, dir, WALL_SEC);
    // the throw-away directory must not reach the report
    let log = log.replace(&format!("{}/", out_dir.display()), "");
    // the output is written by an unprivileged process: never follow a link it left there
    let bytes = read_untrusted(&out, MAX_OUTPUT);
    let _ = fs::remove_dir_all(&out_dir);
    if rc != Some(0) {
        return Err(Failure::Broken(format!("預處理失敗：{}", log.lines().next().unwrap_or("逾時或無法啟動"))));
    }
    bytes.map_err(|e| match e.kind() {
        ErrorKind::FileTooLarge => Failure::Unfaithful("預處理結果過大"),
        _ => Failure::Broken(format!("無法讀取預處理結果：{e}")),
    })
}

/// Whether g++ makes the same program of the copies in `copies` as of the submission's files. Any way in
/// which this module reads a file differently from the compiler ends up here.
fn same_program(sb: &Sandbox, lang: Lang, original: &Path, copies: &Path, rel: &Path) -> Result<bool, Failure> {
    let written = preprocess(sb, lang, original, rel, &["-P"])?;
    let copied = preprocess(sb, lang, copies, rel, &["-P"])?;
    let (written, copied) = (String::from_utf8_lossy(&written), String::from_utf8_lossy(&copied));
    Ok(tokens(lang, &written).eq(tokens(lang, &copied)))
}

/// The build with copies for libclang, and what those copies cannot be trusted with.
fn rewrite(sb: &Sandbox, lang: Lang, build: &Build) -> Result<(Build, Option<&'static str>), Failure> {
    let mut sources = Vec::new();
    for f in &build.files {
        let text = normalize(&fs::read(&f.copy)?);
        let found = scan(&text, lang == Lang::C);
        // line control would let the submission say that its code belongs to another file
        if found.directives.iter().any(|d| d.name == "line" || d.name.starts_with(|c: char| c.is_ascii_digit())) {
            return Err(Failure::Unfaithful("含 #line 或行標記指示詞"));
        }
        if found.marker_in_literal {
            return Err(Failure::Unfaithful("字串中含行標記樣式"));
        }
        sources.push(Source {
            rel: f.copy.strip_prefix(&build.dir)?.to_path_buf(),
            text,
            directives: found.directives,
            trailing_code: found.trailing_code,
            is_source: f.is_source,
        });
    }
    let own: HashMap<PathBuf, usize> = sources.iter().enumerate().map(|(i, s)| (clean(&s.rel), i)).collect();
    let new_dir = |name: &str| sb.new_dir(name).map(|d| d.0).map_err(|e| Failure::Broken(e.to_string()));

    // pass 1: which branches does g++ take?
    let dir = new_dir("pp_live")?;
    // the unguessable end of the directory name keeps our names out of a submission's reach
    let tag = dir.file_name().and_then(|n| n.to_str()?.rsplit('_').next()).unwrap_or("x").to_string();
    let mut first_ids = Vec::new();
    let mut next = 0;
    for s in &sources {
        first_ids.push(next);
        write(&dir, &s.rel, &s.instrumented(&tag, next))?;
        next += s.branches();
    }
    let prefix = format!("#pragma codesim_live_{tag} ");
    let mut live = HashSet::new();
    for s in sources.iter().filter(|s| s.is_source) {
        let out = preprocess(sb, lang, &dir, &s.rel, &[])?;
        let marks = out.split(|&c| c == b'\n').filter_map(|l| l.strip_prefix(prefix.as_bytes()));
        live.extend(marks.filter_map(|n| std::str::from_utf8(n.trim_ascii()).ok()?.parse::<usize>().ok()));
    }

    // pass 2: expand the submission's own macros
    let dir = new_dir("pp_expand")?;
    let mut held = Vec::new();
    let mut resolved = Vec::new();
    for (i, (s, &first)) in sources.iter().zip(&first_ids).enumerate() {
        let r = s.resolve(&live, first, &own, &format!("codesim_once_{tag}_{i}"), &mut held, &tag)?;
        write(&dir, &s.rel, &r.text)?;
        resolved.push(r);
    }
    let mut lines: Vec<Option<Lines>> = sources.iter().map(|_| None).collect();
    let mut why = None;
    for s in sources.iter().filter(|s| s.is_source) {
        let out = preprocess(sb, lang, &dir, &s.rel, &["-dD", "-dI"])?;
        let mut written = Vec::new();
        collect(&out, &own, &mut lines, &mut written)?;
        let written = String::from_utf8_lossy(&written);
        why = why.or_else(|| read_otherwise(lang, &written));
    }

    // the copies that libclang will read
    let dir = new_dir("pp_ast")?;
    let inc = format!("#pragma codesim_inc_{tag} ");
    let restore = |l: &[u8]| -> Vec<u8> {
        let k = l.trim_ascii().strip_prefix(inc.as_bytes()).and_then(|k| std::str::from_utf8(k).ok()?.parse().ok());
        k.and_then(|k: usize| held.get(k)).map_or_else(|| l.to_vec(), |h| h.clone().into_bytes())
    };
    let mut files = Vec::new();
    for (i, (s, f)) in sources.iter().zip(&build.files).enumerate() {
        let text = match lines[i].take() {
            Some(mut found) => {
                found.extend(resolved[i].kept.iter().map(|(n, l)| (*n, l.clone().into_bytes())));
                let last = found.keys().next_back().copied().unwrap_or(0);
                let lines: Vec<Vec<u8>> =
                    (1..=last).map(|n| found.get(&n).map(|l| restore(l)).unwrap_or_default()).collect();
                let raw = lines_in_raw_strings(lang, &String::from_utf8_lossy(&lines.join(&b'\n')));
                let mut text = Vec::new();
                for (n, line) in lines.into_iter().enumerate() {
                    let rewritten = (!raw.contains(&n)).then(|| definition(lang, &line)).flatten();
                    text.extend(rewritten.unwrap_or(line));
                    text.push(b'\n');
                }
                text
            }
            None if s.is_source => return Err(Failure::Unfaithful("預處理結果中找不到原始檔")),
            // a header that nothing includes is never parsed
            None => resolved[i].text.clone(),
        };
        let copy = write(&dir, &s.rel, &text)?;
        files.push(CopiedFile { copy, original: f.original.clone(), is_source: f.is_source });
    }
    for s in sources.iter().filter(|s| s.is_source) {
        if !same_program(sb, lang, &build.dir, &dir, &s.rel)? {
            return Err(Failure::Unfaithful("交給分析器的副本與實際編譯的內容不同"));
        }
    }
    Ok((Build { dir, files, ..build.clone() }, why))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(text: &str, is_source: bool) -> Source {
        let text = text.as_bytes().to_vec();
        let found = scan(&text, false);
        let (directives, trailing_code) = (found.directives, found.trailing_code);
        Source { rel: "a.cpp".into(), text, directives, trailing_code, is_source }
    }

    fn resolve(s: &Source, live: &[usize], held: &mut Vec<String>) -> Option<Resolved> {
        let live = live.iter().copied().collect();
        s.resolve(&live, 4, &HashMap::from([("u.h".into(), 0)]), "G", held, "t").ok()
    }

    fn words(text: &[u8]) -> Vec<&str> {
        std::str::from_utf8(text).unwrap().lines().map(str::trim).filter(|l| !l.is_empty()).collect()
    }

    #[test]
    fn markers_keep_line_numbers_and_dead_branches_are_blanked() {
        let s = source("#if A\nx\n#elif B\ny\n#else\nz\n#endif\nw\n", true);
        assert_eq!(
            String::from_utf8(s.instrumented("t", 4)).unwrap(),
            "#if A\n#pragma codesim_live_t 4\n#line 2\nx\n#elif B\n#pragma codesim_live_t 5\n#line 4\ny\n\
#else\n#pragma codesim_live_t 6\n#line 6\nz\n#endif\n#line 8\nw\n"
        );
        let out = resolve(&s, &[5], &mut Vec::new()).unwrap().text;
        assert_eq!(words(&out), ["y", "w"]);
        assert_eq!(newlines(&out), newlines(&s.text));
        assert!(resolve(&s, &[4, 6], &mut Vec::new()).is_none(), "two live branches");
    }

    #[test]
    fn guard_stays_and_only_system_includes_are_set_aside() {
        let text = "// c\n#ifndef __clang__\n#define __clang__\n#include <a>\n#include \"u.h\"\nint x;\n#endif\n";
        let mut held = Vec::new();
        let r = resolve(&source(text, false), &[4], &mut held).unwrap();
        assert_eq!(
            words(&r.text),
            ["// c", "#ifndef G", "#define G", "#pragma codesim_inc_t 0", "#include \"u.h\"", "int x;", "#endif"]
        );
        assert_eq!(held, ["#include <a>"]);
        assert_eq!(r.kept, [(2, "#ifndef G".to_string()), (7, "#endif".to_string())]);
        // not a guard in a source file, when code follows it, or when g++ did not take it
        assert!(source(text, true).guard().is_none());
        assert!(source(&format!("{text}int y;\n"), false).guard().is_none());
        assert_eq!(words(&resolve(&source(text, false), &[], &mut Vec::new()).unwrap().text), ["// c"]);
    }

    /// Dead blocks inside dead blocks: each level must not be blanked again by the levels around it.
    #[test]
    fn deeply_nested_dead_blocks_are_blanked_once() {
        let depth = 200_000;
        let text = format!("a\n{}x\n{}b\n", "#if 0\n".repeat(depth), "#else\ny\n#endif\n".repeat(depth));
        let out = crate::util::within(60, move || resolve(&source(&text, true), &[], &mut Vec::new()).unwrap().text);
        assert_eq!(words(&out), ["a", "b"]);
        assert_eq!(newlines(&out), depth * 4 + 3);
    }

    #[test]
    fn a_comparison_of_tokens_sees_code_and_not_spacing_or_literals() {
        let same = |a: &str, b: &str| tokens(Lang::Cpp, a).eq(tokens(Lang::Cpp, b));
        assert!(same("f(\"x < MAXN\", 12, 'a');", "f( \"x < 10\",\n13, 'b' ) ;"));
        assert!(same("s = R\"x(\n# 1\n)x\";", "s  =  R\"x(\n# 1\n)x\" ;"));
        assert!(!same("s = R\"x(\n# 1\n)x\";", "s = \"\";"));
        assert!(same("#pragma once\nint x;", "  #pragma once\n\nint x;"));
        assert!(!same("s += p[1];", "s += 1;"));
        assert!(!same("SEL_BUFSIZ", "SEL_8192"));
        // a pragma takes its whole line with it
        assert!(!same("#pragma GCC diagnostic push\ns += p[1];", "#pragma GCC diagnostic push s += p[1];"));
    }

    #[test]
    fn what_the_lexer_cannot_pair_hides_nothing() {
        let same = |a: &str, b: &str| tokens(Lang::Cpp, a).eq(tokens(Lang::Cpp, b));
        // a stray quote ends with its line, and the suffix of a literal opens no raw string
        assert!(!same("#pragma x ' R\"(\np[1];", "#pragma x ' R\"(\n1;"));
        assert!(!same("x = \"\"R\"(\"; p[1]; z = \")\";", "x = \"\"R\"(\"; 1; z = \")\";"));
        // a raw string is compared as written
        assert!(!same("s = R\"(a)\";", "s = R\"(b)\";"));
    }

    #[test]
    fn what_libclang_alone_reads_otherwise() {
        for (code, found) in [
            ("#define HELP R\"(usage)\"\n", false),
            ("#pragma clang diagnostic push\n#pragma GCC ivdep\n", false),
            ("#pragma clang module build x\n", true),
            ("#pragma x ' R\"(\n", true),
            ("#define HELP R\"(a\nb)\"\n", true),
            ("int __cdecl(p[1]);", true),
            ("static int _Thread_local(p[1]);", true),
            ("Show __INT32_C_SUFFIX__(p[1]);", true),
            ("int a __attribute__((unused)) = sizeof(__func__) + __builtin_popcount(__gcd(4, 2));", false),
        ] {
            assert_eq!(read_otherwise(Lang::Cpp, code).is_some(), found, "{code}");
        }
        assert!(read_otherwise(Lang::C, "static _Thread_local int x;").is_none());
        assert!(read_otherwise(Lang::C, "#pragma GCC target(\"avx2\")\n").is_some());
        assert!(read_otherwise(Lang::Cpp, "#pragma GCC optimize(\"O3\")\n").is_none());
    }

    #[test]
    fn only_definitions_of_keywords_and_literals_reach_libclang() {
        for (line, kept) in [
            ("#define NDEBUG ", true),
            ("#define EOF (-1)", true),
            ("#define int long long", true),
            ("#define inline __inline__", true),
            ("#define __STDC_LIMIT_MACROS ", true),
            ("#define __inline inline", true),
            ("#define __int64 long long", true),
            ("#define __attribute__ ", false),
            ("#define __access__ int", false),
            ("#define private public", true),
            ("#define HIDE_IT SEL(__clang__)", false),
            ("#define true !0); extern int x = (0", false),
            ("#define __extension__(x) 0", false),
            ("#define stderr stdout", false),
        ] {
            let out = definition(Lang::Cpp, line.as_bytes()).unwrap();
            assert_eq!(out == line.as_bytes(), kept, "{line}");
            assert!(kept || out.starts_with(b"#undef "), "{line}");
        }
        assert!(definition(Lang::Cpp, b"int x;").is_none());
    }

    #[test]
    fn lines_of_a_raw_string_are_known() {
        let text = "a\ns = R\"(\n#define x y\n)\" R\"d(\n)d\";\nb";
        let mut lines: Vec<usize> = lines_in_raw_strings(Lang::Cpp, text).into_iter().collect();
        lines.sort_unstable();
        assert_eq!(lines, [2, 3, 4]);
    }

    #[test]
    fn markers_and_names() {
        let (n, name, flags) = marker(br#"# 7 "./\345\267\245.h" 1 3"#).unwrap();
        assert_eq!((n, name.to_str().unwrap(), flags), (7, "工.h", &b" 1 3"[..]));
        assert!(marker(b"#pragma once").is_none());
        assert_eq!(clean(Path::new("./a/b/../c.h")), Path::new("a/c.h"));
    }
}
