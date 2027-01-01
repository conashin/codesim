//! libclang has its own preprocessor, so `#ifndef __clang__` and the like could hide code from the
//! AST rules. The AST is therefore built from copies that g++ has already preprocessed:
//!
//! 1. every conditional branch gets a marker `#pragma`, and g++ -E says which ones are live;
//! 2. with dead branches and conditionals blanked and the system `#include`s set aside, g++ -E
//!    expands the submission's own macros. System macros stay for libclang to expand.
//!
//! g++ only ever runs through the sandbox tool runner, and only the lines that belong to the
//! submission's own files are taken from its output.
use crate::directives::{code_text, normalize, scan, Directive, PASTERS};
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

/// A system macro that pastes is left for libclang to expand, with clang's predefines, so a name it puts
/// together can stand for something else than for g++. Digits alone, as in `INT64_C(5)`, name nothing; any
/// other use of such a macro, an alias of it included, counts.
/// `text` holds no comments. `directives`: lines that start with `#` are directives, as in g++ output.
fn pastes_a_name(lang: Lang, text: &[u8], directives: bool) -> bool {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let token = TOKEN.get_or_init(|| {
        // one alternative per kind of token, so that nothing is looked for inside another
        Regex::new(concat!(
            r#"\n|[ \t\r\x0b\x0c]+|(?:u8|[uUL])?R"[^()\\\s"]{0,16}\(|"#,
            r#"(?:u8|[uUL])?(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|"#,
            r#"\.?[0-9](?:[eE][+-]|[\w.])*|(?:\$|[^\W\d])[\w$]*|\S"#
        ))
        .unwrap()
    });
    let text = String::from_utf8_lossy(text);
    // `armed`: the last token was a pasting macro; `depth`: parentheses open in its arguments
    let (mut at, mut line_start, mut armed, mut depth) = (0, true, false, 0usize);
    while let Some(found) = token.find_at(&text, at) {
        let mut t = found.as_str();
        at = found.end();
        if t == "\n" {
            line_start = true;
            continue;
        }
        if t.starts_with([' ', '\t', '\r', '\x0b', '\x0c']) {
            continue;
        }
        if let Some((prefix, delim)) = t.strip_suffix('(').and_then(|t| t.split_once("R\"")) {
            if lang == Lang::C {
                // no raw strings: the prefix is a word, and what follows is read on its own
                at = found.start() + prefix.len() + 1;
                t = "R";
            } else {
                let close = format!("){delim}\"");
                at = text[at..].find(&close).map_or(text.len(), |i| at + i + close.len());
                t = "\"";
            }
        }
        if t == "#" && line_start && directives {
            at = text[at..].find('\n').map_or(text.len(), |i| at + i);
            continue;
        }
        line_start = false;
        let word = !t.contains(['"', '\'']) && t.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$');
        if depth > 0 {
            if word {
                return true;
            }
            match t {
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
        } else if armed {
            if t != "(" {
                return true;
            }
            (armed, depth) = (false, 1);
        } else {
            armed = word && PASTERS.contains(&t);
        }
    }
    armed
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

    /// Index of the `#endif` closing an include guard that wraps the whole header.
    fn guard_end(&self) -> Option<usize> {
        let [first, define, ..] = self.directives.as_slice() else { return None };
        let arg: String = first.arg.split_whitespace().collect();
        let name = match first.name.as_str() {
            "ifndef" => arg.as_str(),
            "if" => arg.strip_prefix("!defined").map(|a| a.trim_start_matches('(').trim_end_matches(')'))?,
            _ => return None,
        };
        if self.is_source || self.trailing_code || first.code_before || name.is_empty() {
            return None;
        }
        if define.name != "define" || define.arg.split_whitespace().next() != Some(name) {
            return None;
        }
        let mut depth = 0;
        for (i, d) in self.directives.iter().enumerate() {
            if Self::opens(d) {
                depth += 1;
            } else if d.name == "endif" {
                depth -= 1;
                if depth == 0 {
                    return (i + 1 == self.directives.len()).then_some(i);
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
        let guard = self.guard_end().filter(|_| live.contains(&first_id));
        let mut out = self.text.clone();
        let mut id = first_id;
        // per open group: how many branches were live, and where the current dead one began
        let mut groups: Vec<(usize, Option<usize>)> = Vec::new();
        // open groups that are in a dead branch: what is inside one is blanked along with it, not
        // again at every level of nesting
        let mut dead = 0usize;
        for (i, d) in self.directives.iter().enumerate().filter(|(_, d)| Self::conditional(d)) {
            if guard.is_some_and(|end| i == 0 || i == end) {
                id += usize::from(i == 0);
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
            let new = if guard.is_some() && i == 0 {
                kept.push((line, format!("#ifndef {once}")));
                format!("#ifndef {once}")
            } else if guard.is_some() && i == 1 {
                format!("#define {once}")
            } else if guard == Some(i) {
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

/// Split preprocessor output into the lines of the submission's own files.
fn collect(output: &[u8], own: &HashMap<PathBuf, usize>, files: &mut [Option<Lines>]) -> Result<(), Failure> {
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
            let slot = lines.entry(line).or_default();
            if !slot.is_empty() {
                slot.push(b' ');
            }
            slot.extend_from_slice(l);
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
        if found.ambiguous_header {
            return Err(Failure::Unfaithful("條件指示詞中的標頭名稱有歧義"));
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
    for s in sources.iter().filter(|s| s.is_source) {
        let out = preprocess(sb, lang, &dir, &s.rel, &["-dD", "-dI"])?;
        collect(&out, &own, &mut lines)?;
    }

    // before expansion too: pass 2 expands own macros in arguments that g++ pastes as they are written
    let written: Vec<Vec<u8>> = resolved.iter().map(|r| r.text.clone()).collect();
    let written = code_text(&written, lang == Lang::C, false).concat();
    let expanded = lines.iter().flatten().any(|l| {
        let text: Vec<u8> = l.values().flat_map(|l| l.iter().copied().chain(*b"\n")).collect();
        pastes_a_name(lang, &text, true)
    });
    let why = (expanded || pastes_a_name(lang, written.as_bytes(), false)).then_some("以系統巨集拼接出名稱");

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
                let mut text = Vec::new();
                for n in 1..=last {
                    text.extend(found.get(&n).map(|l| restore(l)).unwrap_or_default());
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
        assert!(source(text, true).guard_end().is_none());
        assert!(source(&format!("{text}int y;\n"), false).guard_end().is_none());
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
    fn a_pasted_name_is_told_from_pasted_digits() {
        for (code, names) in [
            ("int x = __CONCAT(HIDE_, IT);", true),
            ("int x = __CONCAT (1,\n (B));", true),
            ("long x = INT64_C(5) + UINT64_C(0x10ull) + INT32_C((1 << 3));", false),
            ("long x = INT64_C(0b101) + INT32_C(.5e+3);", false),
            ("const char *s = R\"(\n#)\"; int y = __CONCAT(a, b);", true),
            ("puts(R\"x(\n__CONCAT(a, b)\n)x\");", false),
            ("long y = _ElfW(SEL, 0, N);", true),
            ("__CONCAT", true),
            ("P = __CONCAT;", true),
            ("long x = INT64_C(5); int y = z;", false),
            ("#define A(x) __CONCAT(x, y)\nputs(\"__CONCAT(a, b)\");", false),
        ] {
            assert_eq!(pastes_a_name(Lang::Cpp, code.as_bytes(), true), names, "{code}");
        }
    }

    #[test]
    fn markers_and_names() {
        let (n, name, flags) = marker(br#"# 7 "./\345\267\245.h" 1 3"#).unwrap();
        assert_eq!((n, name.to_str().unwrap(), flags), (7, "工.h", &b" 1 3"[..]));
        assert!(marker(b"#pragma once").is_none());
        assert_eq!(clean(Path::new("./a/b/../c.h")), Path::new("a/c.h"));
    }
}
